//! External Client SDK Session Dispatch & Data/Search Request Handlers.
//!
//! Owns the `native_session.Handler` bridge between `ingress.Server` and
//! `ClusterNode`, scheduling each inbound call on `cpu_exec` with cooperative
//! cancellation/work-budget tracking and completing replies on `state_exec`:
//! - Single-entity atomic mutation (`mutate`) and idempotency verification (`lookup_request`)
//! - Distributed HLC snapshot search (`search`), frozen-cursor paging (`next_page` /
//!   `close_page` with participating shard + schema topology digest validation), and
//!   sorted client route projection (`get_routes`)
//! - Control-plane and bulk-ingest method dispatch to `cluster_control` and `cluster_ingest`
const std = @import("std");
const A = std.mem.Allocator;
const envs = @import("../../runtime/environment.zig");
const run = @import("../../runtime/executor.zig");
const exec_rt = @import("wimble_kernel").runtime.execution;
const hlc = @import("../journal/hlc.zig");
const Generation = @import("../read/generation.zig").Generation;
const shard_state = @import("../shard/shard_state.zig");
const meta_state = @import("meta_state.zig");
const shard_codec = @import("shard_codec.zig");
const hlc_query_types = @import("hlc_query_types.zig");
const hlc_query = @import("hlc_query.zig");
const cluster_query_rpc = @import("cluster_query_rpc.zig");
const cluster_control = @import("cluster_control.zig");
const cluster_iam = @import("cluster_iam.zig");
const cluster_admin_obs = @import("cluster_admin_obs.zig");
const cluster_backup = @import("cluster_backup.zig");
const cluster_lifecycle = @import("cluster_lifecycle.zig");
const cluster_collections = @import("cluster_collections.zig");
const cluster_ingest = @import("cluster_ingest.zig");
const reverse_coordinator = @import("reverse_coordinator.zig");
const page_store_mod = @import("page_store.zig");
const hlc_snapshot = @import("../query/hlc_snapshot.zig");
const inspect_source = @import("../query/inspect_source.zig");
const ids = @import("../source/identity.zig");
const wire = @import("../../protocol/client/root.zig");
const search_values = @import("../../protocol/search/values.zig");
const native_session = @import("../gateway/native_session.zig");
const gw_output = @import("../gateway/output.zig");
const obs_log = @import("../gateway/obs_log.zig");
const ShardWorker = @import("shard_worker.zig").ShardWorker;
const ClusterNode = @import("cluster_node.zig").ClusterNode;

fn emitSlowQueryLog(node: *ClusterNode, call: *const native_session.RequestContext, elapsed_ns: u64, call_err: ?anyerror) void {
    const redact = node.obs.redactSensitive();
    const outcome: []const u8 = if (call_err) |e| @errorName(e) else "ok";
    switch (call.method) {
        .search => {
            var arena = std.heap.ArenaAllocator.init(node.allocator);
            defer arena.deinit();
            var sum_buf: [640]u8 = undefined;
            var kind: ?[]const u8 = null;
            const summary: []const u8 = if (wire.methods.readSearch(arena.allocator(), call.input, node.domain)) |sreq| blk_s: {
                if (sreq.kinds) |ks| {
                    if (ks.len != 0) kind = ks[0];
                }
                break :blk_s obs_log.summarizeSearchQuery(&sum_buf, sreq, redact);
            } else |_| "op=search parse_failed";
            node.obs.recordAlways(.{
                .level = .warn,
                .event = .slow_query,
                .method = "search",
                .principal = call.principal.client,
                .kind = kind,
                .duration_ns = elapsed_ns,
                .outcome = outcome,
                .observation = call.observation,
                .redacted = redact,
                .summary = summary,
            });
        },
        .get_entity => {
            var arena = std.heap.ArenaAllocator.init(node.allocator);
            defer arena.deinit();
            var sum_buf: [256]u8 = undefined;
            var kind: ?[]const u8 = null;
            const summary: []const u8 = if (wire.methods.readGetEntity(arena.allocator(), call.input, node.domain)) |ge| blk_ge: {
                kind = ge.key.kind;
                break :blk_ge obs_log.summarizeGetEntity(&sum_buf, ge.key.kind, ge.key.key, call.input.len, redact);
            } else |_| "op=get_entity parse_failed";
            node.obs.recordAlways(.{
                .level = .warn,
                .event = .slow_query,
                .method = "get_entity",
                .principal = call.principal.client,
                .kind = kind,
                .duration_ns = elapsed_ns,
                .outcome = outcome,
                .observation = call.observation,
                .redacted = redact,
                .summary = summary,
            });
        },
        .next_page => {
            var sum_buf: [128]u8 = undefined;
            const summary = std.fmt.bufPrint(&sum_buf, "op=next_page input_bytes={d}", .{call.input.len}) catch "op=next_page";
            node.obs.recordAlways(.{
                .level = .warn,
                .event = .slow_query,
                .method = "next_page",
                .principal = call.principal.client,
                .duration_ns = elapsed_ns,
                .outcome = outcome,
                .observation = call.observation,
                .redacted = redact,
                .summary = summary,
            });
        },
        else => {},
    }
}

fn emitSlowWriteLog(node: *ClusterNode, call: *const native_session.RequestContext, elapsed_ns: u64, call_err: ?anyerror) void {
    const redact = node.obs.redactSensitive();
    const outcome: []const u8 = if (call_err) |e| @errorName(e) else "ok";
    switch (call.method) {
        .mutate => {
            var sum_buf: [256]u8 = undefined;
            var kind: ?[]const u8 = null;
            var shard_id: ?u64 = null;
            const summary: []const u8 = if (wire.methods.readMutation(call.input)) |parsed| blk_m: {
                kind = parsed.header.key.kind;
                if (ids.entityDigest(.{ .kind = parsed.header.key.kind, .key = parsed.header.key.key })) |digest| {
                    const hash = std.mem.readInt(u64, digest[0..8], .big);
                    node.raft_lock.lockUncancelable(node.io);
                    if (node.meta.lookupShard(parsed.header.key.kind, hash)) |p| shard_id = p.shard_id;
                    node.raft_lock.unlock(node.io);
                } else |_| {}
                break :blk_m obs_log.summarizeMutation(&sum_buf, parsed.header.operation, parsed.header.key.kind, parsed.header.key.key, call.input.len, redact);
            } else |_| "op=mutate parse_failed";
            node.obs.recordAlways(.{
                .level = .warn,
                .event = .slow_write,
                .shard_id = shard_id,
                .method = "mutate",
                .principal = call.principal.client,
                .kind = kind,
                .duration_ns = elapsed_ns,
                .outcome = outcome,
                .observation = call.observation,
                .redacted = redact,
                .summary = summary,
            });
        },
        .append_ingest, .seal_ingest => {
            var sum_buf: [128]u8 = undefined;
            const mname = @tagName(call.method);
            const summary = std.fmt.bufPrint(&sum_buf, "op={s} input_bytes={d}", .{ mname, call.input.len }) catch mname;
            node.obs.recordAlways(.{
                .level = .warn,
                .event = .slow_write,
                .method = mname,
                .principal = call.principal.client,
                .duration_ns = elapsed_ns,
                .outcome = outcome,
                .observation = call.observation,
                .redacted = redact,
                .summary = summary,
            });
        },
        else => {},
    }
}

fn isAdminMethod(method: wire.types.Method) bool {
    return method.isSchema() or method.isLayout() or method.isMembership() or method.isOwner() or method.isBackup() or method == .rotate_encryption_key or method == .create_collection or method == .update_collection_schema or method == .drop_collection or (method.isIam() and method != .iam_whoami and method != .iam_authenticate);
}

fn methodActionName(method: wire.types.Method) []const u8 {
    return switch (method) {
        .search, .next_page, .close_page, .get_entity, .get_routes, .get_by_query, .list_collections, .get_collection, .analyze_text, .iam_whoami, .iam_authenticate, .admin_cluster_overview, .admin_list_jobs, .admin_list_backups, .admin_read_logs => "read",
        .mutate, .lookup_request, .begin_ingest, .append_ingest, .seal_ingest, .get_ingest, .cancel_ingest, .begin_delete_by_query, .begin_update_by_query, .cancel_by_query => "write",
        .begin_schema, .get_schema, .cancel_schema, .begin_layout, .get_layout, .cancel_layout, .begin_membership, .get_membership, .begin_owner, .get_owner, .begin_backup, .get_backup, .verify_backup, .begin_restore, .get_restore, .rotate_encryption_key, .create_collection, .update_collection_schema, .drop_collection, .iam_list_roles, .iam_put_role, .iam_delete_role, .iam_list_users, .iam_put_user, .iam_delete_user, .iam_list_api_keys, .iam_create_api_key, .iam_revoke_api_key => "admin",
    };
}

const CallExecOutcome = struct {
    encoded: ?*gw_output.Encoded = null,
    err: ?anyerror = null,
    elapsed_ns: u64 = 0,
};

fn recordClientMethodMetric(self: *ClusterNode, method: wire.types.Method) void {
    _ = self.client_requests_total.fetchAdd(1, .monotonic);
    switch (method) {
        .search, .next_page, .close_page, .get_entity, .analyze_text => _ = self.search_requests_total.fetchAdd(1, .monotonic),
        .mutate, .lookup_request, .begin_delete_by_query, .begin_update_by_query, .get_by_query, .cancel_by_query => _ = self.mutate_requests_total.fetchAdd(1, .monotonic),
        .begin_ingest, .append_ingest, .seal_ingest, .get_ingest, .cancel_ingest => _ = self.ingest_requests_total.fetchAdd(1, .monotonic),
        .get_routes, .begin_schema, .get_schema, .cancel_schema, .begin_layout, .get_layout, .cancel_layout, .begin_membership, .get_membership, .begin_owner, .get_owner, .begin_backup, .get_backup, .verify_backup, .begin_restore, .get_restore, .rotate_encryption_key, .create_collection, .list_collections, .get_collection, .update_collection_schema, .drop_collection, .iam_authenticate, .iam_whoami, .iam_list_roles, .iam_put_role, .iam_delete_role, .iam_list_users, .iam_put_user, .iam_delete_user, .iam_list_api_keys, .iam_create_api_key, .iam_revoke_api_key, .admin_cluster_overview, .admin_list_jobs, .admin_list_backups, .admin_read_logs => _ = self.control_requests_total.fetchAdd(1, .monotonic),
    }
}

fn recordMethodLatency(self: *ClusterNode, method: wire.types.Method, elapsed_ns: u64) void {
    switch (method) {
        .search, .next_page, .get_entity => self.search_latency_hist.recordNs(elapsed_ns),
        .mutate, .append_ingest, .seal_ingest => self.mutate_latency_hist.recordNs(elapsed_ns),
        else => {},
    }
}

/// Single execution pipeline shared by native TLS ingress (`CallJob.runWorker`)
/// and optional in-process direct HTTP (`executeDirectCall`): work budget scope,
/// dispatch, audit logging, and slow-query/slow-write logging stay identical.
fn runClientCallCore(
    self: *ClusterNode,
    call: *const native_session.RequestContext,
    cancelled: *std.atomic.Value(bool),
    body_limit: usize,
    started_ns: i96,
) CallExecOutcome {
    const max_work: u64 = switch (call.method) {
        .search, .next_page, .get_entity, .lookup_request => 500_000_000,
        else => std.math.maxInt(u64),
    };
    var exec_scope = exec_rt.Scope{ .cancelled = cancelled, .max_work = max_work };
    exec_scope.enter();
    defer exec_scope.leave();

    var out: CallExecOutcome = .{};
    out.encoded = handleClientCallWithLimit(self, call, cancelled, body_limit) catch |err| blk: {
        std.log.warn("ClusterNode handleClientCall method={s} err={s}", .{ @tagName(call.method), @errorName(err) });
        out.err = err;
        if (err == error.Forbidden or err == error.PrivilegeEscalation or err == error.Unauthorized) {
            self.audit.record(.{
                .event = .access_denied,
                .outcome = .denied,
                .principal = call.principal.client,
                .method = @tagName(call.method),
                .action = methodActionName(call.method),
                .detail = if (err == error.PrivilegeEscalation) "privilege_escalation" else @errorName(err),
            });
        } else if (isAdminMethod(call.method)) {
            self.audit.record(.{
                .event = .admin_rpc,
                .outcome = .failed,
                .principal = call.principal.client,
                .method = @tagName(call.method),
                .action = "admin",
                .detail = @errorName(err),
            });
        }
        break :blk null;
    };
    if (out.encoded != null and isAdminMethod(call.method)) {
        self.audit.record(.{
            .event = .admin_rpc,
            .outcome = .ok,
            .principal = call.principal.client,
            .method = @tagName(call.method),
            .action = "admin",
        });
    }
    const done_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
    out.elapsed_ns = if (done_ns > started_ns) @intCast(done_ns - started_ns) else 0;
    switch (call.method) {
        .search, .next_page, .get_entity => {
            if (self.obs.shouldLogSlowQuery(out.elapsed_ns)) {
                emitSlowQueryLog(self, call, out.elapsed_ns, out.err);
            }
        },
        .mutate, .append_ingest, .seal_ingest => {
            if (self.obs.shouldLogSlowWrite(out.elapsed_ns)) {
                emitSlowWriteLog(self, call, out.elapsed_ns, out.err);
            }
        },
        else => {},
    }
    return out;
}

const CallJob = struct {
    node: *ClusterNode,
    call: *native_session.Call,
    work_node: run.Node = undefined,
    done_node: run.Node = undefined,
    /// Pre-reserved `state_exec` `.progress` credit guarantees `runWorker -> runDone`
    /// completion handoff can never lose queue admission or leave `call.backend`
    /// dangling / `ingress_closed` permanently stalled (`ZS-372`).
    done_credit: run.Credit = .{},
    started_ns: i96 = 0,
    cancelled: std.atomic.Value(bool) = .init(false),
    encoded: ?*gw_output.Encoded = null,
    err: ?anyerror = null,

    fn runWorker(ptr: *anyopaque) void {
        const self: *CallJob = @ptrCast(@alignCast(ptr));
        const stream_limit: usize = if (self.call.stream) |st|
            (std.math.cast(usize, st.result_limit) orelse self.node.plan.ingress.response_bytes)
        else
            self.node.plan.ingress.response_bytes;
        const req_ctx = self.call.requestContext();
        const out = runClientCallCore(self.node, &req_ctx, &self.cancelled, stream_limit, self.started_ns);
        self.encoded = out.encoded;
        self.err = out.err;
        var dn: ?*run.Node = &self.done_node;
        // `state_exec.close()` strictly runs AFTER `ingress_closed` (which waits for
        // `call.finished()` in `runDone`), and `done_credit` was reserved in `onClientStart`.
        self.node.state_exec.submitReserved(&self.done_credit, &dn) catch @panic("state_exec closed while CallJob still active");
    }

    fn runDone(ptr: *anyopaque) void {
        const self: *CallJob = @ptrCast(@alignCast(ptr));
        const n = self.node;
        const call = self.call;
        const now_ns = std.Io.Clock.awake.now(n.io).nanoseconds;
        const elapsed_ns: u64 = if (now_ns > self.started_ns) @intCast(now_ns - self.started_ns) else 0;
        recordMethodLatency(n, call.method, elapsed_ns);
        call.backend = null;
        if (self.encoded) |enc| {
            var handle: ?*gw_output.Encoded = enc;
            call.complete(&handle) catch |err| {
                _ = n.client_errors_total.fetchAdd(1, .monotonic);
                if (handle) |h| h.destroy();
                call.fail(gw_output.errorCode(err));
            };
        } else {
            _ = n.client_errors_total.fetchAdd(1, .monotonic);
            const err = self.err orelse error.InternalError;
            const code = gw_output.errorCode(err);
            if (gw_output.isPreProposalRejection(err)) {
                call.reject(code);
            } else {
                call.fail(code);
            }
        }
        call.finished();
        self.done_credit.release();
        n.allocator.destroy(self);
    }
};

pub fn onIngressClosed(ptr: *anyopaque) void {
    const self: *ClusterNode = @ptrCast(@alignCast(ptr));
    self.shutdown_lock.lockUncancelable(self.io);
    self.ingress_closed.set(self.io);
    self.shutdown_cond.broadcast(self.io);
    self.shutdown_lock.unlock(self.io);
}

pub fn onClientStart(ptr: *anyopaque, call: *native_session.Call) void {
    const self: *ClusterNode = @ptrCast(@alignCast(ptr));
    recordClientMethodMetric(self, call.method);
    const job = self.allocator.create(CallJob) catch {
        _ = self.client_errors_total.fetchAdd(1, .monotonic);
        call.reject(.resource_exhausted);
        call.finished();
        return;
    };
    job.* = .{
        .node = self,
        .call = call,
        .work_node = .{ .context = job, .run = CallJob.runWorker },
        .done_node = .{ .context = job, .run = CallJob.runDone },
        .started_ns = std.Io.Clock.awake.now(self.io).nanoseconds,
    };
    self.state_exec.reserve(&job.done_credit, .progress) catch {
        _ = self.client_errors_total.fetchAdd(1, .monotonic);
        self.allocator.destroy(job);
        call.reject(.resource_exhausted);
        call.finished();
        return;
    };
    call.backend = job;
    var wn: ?*run.Node = &job.work_node;
    const is_write_method = switch (call.method) {
        .mutate, .begin_ingest, .append_ingest, .seal_ingest, .get_ingest, .cancel_ingest => true,
        else => false,
    };
    const target_exec = if (is_write_method) self.write_exec else self.cpu_exec;
    target_exec.submit(&wn, .data) catch {
        _ = self.client_errors_total.fetchAdd(1, .monotonic);
        job.done_credit.release();
        call.backend = null;
        self.allocator.destroy(job);
        call.reject(.resource_exhausted);
        call.finished();
    };
}

pub fn onClientCancel(ptr: *anyopaque, call: *native_session.Call, _: anyerror) void {
    const self: *ClusterNode = @ptrCast(@alignCast(ptr));
    if (call.backend) |bptr| {
        const job: *CallJob = @ptrCast(@alignCast(bptr));
        job.cancelled.store(true, .release);
        self.notifyByQueryWaiters();
    }
}

fn remainingTimeoutNs(self: *const ClusterNode, deadline: i96, default_ns: u64) !u64 {
    if (deadline <= 0) return default_ns;
    const now = std.Io.Clock.awake.now(self.io).nanoseconds;
    if (now >= deadline) return error.DeadlineExceeded;
    return @min(@as(u64, @intCast(deadline - now)), default_ns);
}

fn scopeRequestId(a: A, client: []const u8, req_id: []const u8) ![]u8 {
    if (req_id.len == 0) return a.dupe(u8, "");
    return std.fmt.allocPrint(a, "{s}\x00{s}", .{ client, req_id });
}

pub const DirectCancelNode = struct {
    cancelled: *std.atomic.Value(bool),
    prev: ?*DirectCancelNode = null,
    next: ?*DirectCancelNode = null,
};

/// Tracks active in-process direct RPCs under `ClusterNode.shutdown_lock` so
/// graceful drain, stop cancellation, and teardown wait share one lifecycle.
pub const DirectCallTracker = struct {
    active: usize = 0,
    head: ?*DirectCancelNode = null,

    pub fn linkLocked(self: *DirectCallTracker, node: *DirectCancelNode) void {
        node.prev = null;
        node.next = self.head;
        if (self.head) |h| h.prev = node;
        self.head = node;
        self.active += 1;
    }

    pub fn unlinkLocked(self: *DirectCallTracker, node: *DirectCancelNode) bool {
        if (node.prev) |p| p.next = node.next else self.head = node.next;
        if (node.next) |n| n.prev = node.prev;
        node.prev = null;
        node.next = null;
        self.active -= 1;
        return self.active == 0;
    }

    pub fn cancelAllLocked(self: *DirectCallTracker) void {
        var cur = self.head;
        while (cur) |node| : (cur = node.next) {
            node.cancelled.store(true, .release);
        }
    }
};

pub const DirectCaller = union(enum) {
    /// Open/unauthenticated request; ONLY permitted when live `AuthView` has no static
    /// credentials, no IAM users/API keys, and `force_require_auth == false`.
    open_anonymous,
    /// Static bearer credential SHA-256 digest re-verified against live `CredentialSnapshot`.
    static_token_sha256: [32]u8,
    /// Meta-Raft IAM principal (`user:<name>` / `apikey:<id>`) verified against live `IamSnapshot`.
    iam_act_as: []const u8,
    /// Dedicated login / API-key verification probe ONLY permitted for `.iam_authenticate`.
    iam_authenticate_probe,
};

pub const DirectReply = struct {
    encoded: ?*gw_output.Encoded = null,
    error_status: wire.types.Status = .not_accepted,
    error_code: wire.types.Code = .ok,

    pub fn deinit(self: *DirectReply) void {
        if (self.encoded) |enc| {
            enc.destroy();
            self.encoded = null;
        }
    }
};

/// Execute one client RPC synchronously in-process against `ClusterNode` (used by
/// optional embedded HTTP mode in `burnish serve --http-listen` with 0 loopback TLS hop).
/// Shares `write_exec`/`cpu_exec` admission, `DirectCallTracker` drain/cancel lifecycle,
/// and live `AuthView` credential/IAM verification with native TLS ingress.
pub fn executeDirectCall(
    self: *ClusterNode,
    method: wire.types.Method,
    input: []const u8,
    identity: ?[]const u8,
    caller: DirectCaller,
    force_require_auth: bool,
    observation: ?wire.negotiation.ObservationContext,
    deadline_ns: u64,
    response_bytes: usize,
    cancelled: *std.atomic.Value(bool),
) DirectReply {
    const gw_config = @import("../gateway/configuration.zig");

    if (cancelled.load(.acquire)) {
        return .{ .error_status = .not_accepted, .error_code = .cancelled };
    }

    var cancel_node = DirectCancelNode{ .cancelled = cancelled };
    {
        self.shutdown_lock.lockUncancelable(self.io);
        if (self.draining.load(.acquire) or self.stopping.load(.acquire)) {
            self.shutdown_lock.unlock(self.io);
            return .{ .error_status = .not_accepted, .error_code = .unavailable };
        }
        self.direct_calls.linkLocked(&cancel_node);
        self.shutdown_lock.unlock(self.io);
    }
    defer {
        self.shutdown_lock.lockUncancelable(self.io);
        const became_idle = self.direct_calls.unlinkLocked(&cancel_node);
        if (became_idle) self.shutdown_cond.broadcast(self.io);
        self.shutdown_lock.unlock(self.io);
    }

    recordClientMethodMetric(self, method);
    if (input.len > self.plan.ingress.input_bytes) {
        _ = self.client_errors_total.fetchAdd(1, .monotonic);
        return .{ .error_status = .not_accepted, .error_code = .input_too_large };
    }
    const eff_response_bytes = @min(response_bytes, self.plan.ingress.response_bytes);

    var auth_view = self.gw_configuration.retainAuthView();
    defer auth_view.release();

    const now_real = std.Io.Clock.real.now(self.io).nanoseconds;
    const now_ms: u64 = if (now_real > 0) @intCast(@divTrunc(now_real, std.time.ns_per_ms)) else 0;
    const resolved_principal: gw_config.Principal = switch (caller) {
        .iam_authenticate_probe => blk_probe: {
            if (method != .iam_authenticate) {
                _ = self.client_errors_total.fetchAdd(1, .monotonic);
                return .{ .error_status = .not_accepted, .error_code = .forbidden };
            }
            break :blk_probe .{
                .management = false,
                .permissions = .{},
                .client = "http-auth",
                .kinds = null,
                .cluster_perms = wire.iam.ClusterPerms.impersonate,
                .kind_rules = &.{},
            };
        },
        .iam_act_as => |target| blk_iam: {
            wire.iam.validateActAs(target) catch {
                _ = self.client_errors_total.fetchAdd(1, .monotonic);
                return .{ .error_status = .not_accepted, .error_code = .invalid_input };
            };
            break :blk_iam auth_view.iam.lookupActAs(target, now_ms) orelse {
                _ = self.client_errors_total.fetchAdd(1, .monotonic);
                return .{ .error_status = .not_accepted, .error_code = .unauthorized };
            };
        },
        .static_token_sha256 => |digest| blk_st: {
            break :blk_st gw_config.lookupByDigest(auth_view.cred.credentials, digest) orelse {
                self.audit.record(.{
                    .event = .auth_failed,
                    .outcome = .denied,
                    .method = @tagName(method),
                    .detail = "revoked_or_unknown_static_token",
                });
                _ = self.client_errors_total.fetchAdd(1, .monotonic);
                return .{ .error_status = .not_accepted, .error_code = .unauthorized };
            };
        },
        .open_anonymous => blk_open: {
            const live_auth_active = force_require_auth or
                auth_view.cred.credentials.len != 0 or
                auth_view.iam.users.count() != 0 or
                auth_view.iam.api_keys.len != 0;
            if (live_auth_active) {
                _ = self.client_errors_total.fetchAdd(1, .monotonic);
                return .{ .error_status = .not_accepted, .error_code = .unauthorized };
            }
            break :blk_open .{
                .management = true,
                .permissions = gw_config.Permissions.admin_all,
                .client = "anonymous",
                .kinds = null,
            };
        },
    };

    const started_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
    const deadline: i96 = std.math.add(i96, started_ns, @as(i96, @intCast(deadline_ns))) catch std.math.maxInt(i96);
    const req_ctx = native_session.RequestContext{
        .observation = observation,
        .principal = resolved_principal,
        .method = method,
        .negotiated_features = self.ingress.identity.features,
        .identity = identity,
        .input = input,
        .deadline = deadline,
        .terminal_limit = self.plan.ingress.frame_bytes,
    };

    const is_write_method = switch (method) {
        .mutate, .begin_ingest, .append_ingest, .seal_ingest, .get_ingest, .cancel_ingest => true,
        else => false,
    };
    const target_exec = if (is_write_method) self.write_exec else self.cpu_exec;
    const out: CallExecOutcome = if (target_exec.isCurrent())
        runClientCallCore(self, &req_ctx, cancelled, eff_response_bytes, started_ns)
    else blk_exec: {
        const DirectJob = struct {
            node: *ClusterNode,
            ctx: *const native_session.RequestContext,
            cancelled: *std.atomic.Value(bool),
            body_limit: usize,
            started_ns: i96,
            done: std.Io.Event = .unset,
            outcome: CallExecOutcome = .{},
            work_node: run.Node = undefined,

            fn runWorker(ptr: *anyopaque) void {
                const job: *@This() = @ptrCast(@alignCast(ptr));
                job.outcome = runClientCallCore(job.node, job.ctx, job.cancelled, job.body_limit, job.started_ns);
                job.done.set(job.node.io);
            }
        };
        var job = DirectJob{
            .node = self,
            .ctx = &req_ctx,
            .cancelled = cancelled,
            .body_limit = eff_response_bytes,
            .started_ns = started_ns,
        };
        job.work_node = .{ .context = &job, .run = DirectJob.runWorker };
        var wn: ?*run.Node = &job.work_node;
        target_exec.submit(&wn, .data) catch {
            _ = self.client_errors_total.fetchAdd(1, .monotonic);
            return .{ .error_status = .not_accepted, .error_code = .resource_exhausted };
        };
        const wait_ns: i64 = @intCast(@min(deadline_ns, std.math.maxInt(i64)));
        job.done.waitTimeout(self.io, .{
            .duration = .{ .raw = .fromNanoseconds(wait_ns), .clock = .awake },
        }) catch |err| switch (err) {
            error.Timeout => {
                const already_cancelled = cancelled.swap(true, .acq_rel);
                self.notifyByQueryWaiters();
                self.ingest_lock.lockUncancelable(self.io);
                self.ingest_cond.broadcast(self.io);
                self.ingest_lock.unlock(self.io);
                job.done.waitUncancelable(self.io);
                if (job.outcome.encoded == null and !already_cancelled) {
                    if (job.outcome.err == null or job.outcome.err.? == error.Cancelled) {
                        job.outcome.err = error.DeadlineExceeded;
                    }
                }
            },
            else => {
                cancelled.store(true, .release);
                self.notifyByQueryWaiters();
                self.ingest_lock.lockUncancelable(self.io);
                self.ingest_cond.broadcast(self.io);
                self.ingest_lock.unlock(self.io);
                job.done.waitUncancelable(self.io);
            },
        };
        break :blk_exec job.outcome;
    };

    recordMethodLatency(self, method, out.elapsed_ns);
    if (out.encoded) |enc| {
        return .{ .encoded = enc };
    }
    _ = self.client_errors_total.fetchAdd(1, .monotonic);
    const err = out.err orelse error.InternalError;
    return .{
        .encoded = null,
        .error_status = if (gw_output.isPreProposalRejection(err)) .not_accepted else .observation_failed,
        .error_code = gw_output.errorCode(err),
    };
}

fn handleClientCallWithLimit(self: *ClusterNode, call: *const native_session.RequestContext, cancelled: *std.atomic.Value(bool), body_limit: usize) !*gw_output.Encoded {
    if (cancelled.load(.acquire)) return error.Cancelled;
    const limits = gw_output.Limits{
        .body_bytes = @min(self.plan.ingress.response_bytes, body_limit),
        .terminal_bytes = call.terminal_limit,
    };
    const out_env = self.control_env;
    const req_id = call.identity orelse "";

    return switch (call.method) {
        .mutate => handleMutate(self, out_env, call, req_id, limits),
        .lookup_request => handleLookupRequest(self, out_env, call, req_id, limits),
        .search => handleSearch(self, out_env, call, cancelled, limits),
        .next_page => handleNextPage(self, out_env, call, cancelled, limits),
        .close_page => handleClosePage(self, out_env, call, limits),
        .get_entity => handleGetEntity(self, out_env, call, cancelled, limits),
        .get_routes => handleGetRoutes(self, out_env, call, limits),
        .begin_ingest, .append_ingest, .seal_ingest, .get_ingest, .cancel_ingest => cluster_ingest.handleIngest(self, out_env, call, cancelled, limits),
        .begin_schema, .get_schema, .cancel_schema => cluster_control.handleSchema(self, out_env, call, cancelled, limits),
        .begin_layout, .get_layout, .cancel_layout => cluster_control.handleLayout(self, out_env, call, cancelled, limits),
        .begin_membership, .get_membership => cluster_control.handleMembership(self, out_env, call, cancelled, limits),
        .begin_owner, .get_owner => cluster_control.handleOwner(self, out_env, call, cancelled, limits),
        .begin_backup, .get_backup, .verify_backup, .begin_restore, .get_restore => cluster_backup.handleBackupRpc(self, out_env, call, cancelled, limits),
        .begin_delete_by_query, .begin_update_by_query, .get_by_query, .cancel_by_query, .rotate_encryption_key => cluster_lifecycle.handleLifecycleRpc(self, out_env, call, cancelled, limits),
        .create_collection, .list_collections, .get_collection, .update_collection_schema, .drop_collection, .analyze_text => cluster_collections.handleCollectionRpc(self, out_env, call, limits),
        .iam_authenticate, .iam_whoami, .iam_list_roles, .iam_put_role, .iam_delete_role, .iam_list_users, .iam_put_user, .iam_delete_user, .iam_list_api_keys, .iam_create_api_key, .iam_revoke_api_key => cluster_iam.handleIamRpc(self, out_env, call, limits),
        .admin_cluster_overview, .admin_list_jobs, .admin_list_backups, .admin_read_logs => cluster_admin_obs.handleAdminObsRpc(self, out_env, call, limits),
    };
}

fn handleMutate(self: *ClusterNode, out_env: *envs.Environment, call: *const native_session.RequestContext, req_id: []const u8, limits: gw_output.Limits) !*gw_output.Encoded {
    const KA = wire.iam.KindActions;
    if (!call.principal.allowsAnyDataAction(KA.write) and !call.principal.allowsAnyDataAction(KA.delete)) return error.Forbidden;
    const parsed = try wire.methods.readMutation(call.input);
    if (!std.mem.eql(u8, &parsed.header.domain, &self.domain)) return error.WrongDomain;
    const req_bit: u8 = if (parsed.header.operation == .delete) KA.delete else KA.write;
    if (!call.principal.allowsData(req_bit, parsed.header.key.kind)) return error.Forbidden;

    const digest = try ids.entityDigest(.{ .kind = parsed.header.key.kind, .key = parsed.header.key.key });
    const hash = std.mem.readInt(u64, digest[0..8], .big);
    var shard_id: u64 = self.lookupShardForKeyFast(parsed.header.key.kind, hash) orelse return error.UnknownEntityKind;
    const sschema = try self.retainSchema(parsed.header.key.kind);
    defer sschema.release();

    const scoped_req_id = try scopeRequestId(self.allocator, call.principal.client, req_id);
    defer self.allocator.free(scoped_req_id);

    const prep = try shard_codec.prepareSdkMutation(self.allocator, sschema, self.domain, scoped_req_id, call.input, self.plan.max_input_bytes);
    defer self.allocator.free(prep.body_owned);

    var outcomes: std.ArrayList(shard_state.ItemOutcome) = .empty;
    defer outcomes.deinit(self.allocator);
    var local_emitted_rev = false;
    var local_commit_idx: u64 = 0;
    const commit_ts: hlc.Timestamp = blk_sub: {
        var attempt: usize = 0;
        while (attempt < 2) : (attempt += 1) {
            const batch_buf = try shard_state.encodeBatch(self.allocator, shard_id, &.{prep.item});
            defer batch_buf.release();
            outcomes.clearRetainingCapacity();
            local_emitted_rev = false;
            local_commit_idx = 0;
            const timeout_ns = try remainingTimeoutNs(self, call.deadline, 10 * std.time.ns_per_s);
            const sub_res: anyerror!hlc.Timestamp = blk_call: {
                const cts = self.submitToShardLeaderEx(shard_id, batch_buf, timeout_ns, &outcomes, &local_emitted_rev, &local_commit_idx) catch |err| break :blk_call err;
                if (outcomes.items.len != 0 and outcomes.items[0].tag == .rejected_frozen) {
                    break :blk_call error.TopologyFrozen;
                }
                break :blk_call cts;
            };
            if (sub_res) |cts| {
                break :blk_sub cts;
            } else |err| switch (err) {
                error.TopologyFrozen, error.UnknownShard, error.ShardNotLocal, error.ShardUnavailable => {
                    // Refresh `MetaState` once; if topology cutover already completed to a new
                    // child/merged shard, re-encode & submit seamlessly, else propagate.
                    cluster_control.syncMetaFromLeader(self);
                    const next_sid: ?u64 = blk_next: {
                        self.raft_lock.lockUncancelable(self.io);
                        defer self.raft_lock.unlock(self.io);
                        if (self.meta.lookupShard(parsed.header.key.kind, hash)) |p| break :blk_next p.shard_id;
                        break :blk_next null;
                    };
                    if (attempt == 0 and next_sid != null and next_sid.? != shard_id) {
                        shard_id = next_sid.?;
                        continue;
                    }
                    return if (err == error.ShardUnavailable) error.ShardUnavailable else error.TopologyFrozen;
                },
                else => return err,
            }
        }
        return error.TopologyFrozen;
    };
    if (outcomes.items.len == 0) return error.InternalError;
    const oc = outcomes.items[0];

    var inc32: [32]u8 = @splat(0);
    @memcpy(inc32[0..16], &oc.incarnation);
    const applied = (oc.tag == .applied);
    var final_ts: hlc.Timestamp = if (oc.replayed) oc.hlc_ts else @max(oc.hlc_ts, commit_ts);
    if (applied and !oc.replayed and local_emitted_rev) {
        if (local_commit_idx != 0) {
            switch (reverse_coordinator.waitOriginDrain(self, .{ .shard_id = shard_id, .index = local_commit_idx })) {
                .synced => |rev_ts| if (rev_ts > final_ts) {
                    final_ts = rev_ts;
                },
                .deferred => std.log.warn(
                    "ClusterNode cross-shard reverse drain deferred shard={d} index={d}; fresh/at_least relational reads will fail closed until target recovers",
                    .{ shard_id, local_commit_idx },
                ),
            }
        } else {
            reverse_coordinator.waitRemoteDrain(self);
            const rev_ts = self.rev.last_commit_ts.load(.acquire);
            if (rev_ts > final_ts) final_ts = rev_ts;
        }
        _ = try self.raft_host.clock.observeCommitted(final_ts);
    }
    const rejection: wire.types.Rejection = switch (oc.tag) {
        .applied => .missing,
        .rejected_existence => if (parsed.header.existence == .missing) .already_present else .missing,
        .rejected_incarnation => .incarnation_mismatch,
        .rejected_revision => .revision_mismatch,
        .rejected_conflict => return error.IdentityCollision,
        .rejected_schema => return error.SchemaChanged,
        .rejected_frozen => return error.TopologyFrozen,
        .rejected_invalid_input => return error.InvalidInput,
    };
    return gw_output.Encoded.mutationDirect(
        out_env,
        req_id,
        applied,
        .{ .present = parsed.header.operation != .delete, .incarnation = inc32, .revision = oc.revision },
        rejection,
        prep.item.request_digest,
        .{ .domain = self.domain, .sequence = final_ts },
        limits,
    );
}

fn handleLookupRequest(self: *ClusterNode, out_env: *envs.Environment, call: *const native_session.RequestContext, req_id: []const u8, limits: gw_output.Limits) !*gw_output.Encoded {
    const KA = wire.iam.KindActions;
    if (!call.principal.allowsAnyDataAction(KA.write) and !call.principal.allowsAnyDataAction(KA.delete)) return error.Forbidden;
    const proof = try wire.methods.readLookup(call.input);
    if (!std.mem.eql(u8, &proof.original.header.domain, &self.domain)) return error.WrongDomain;
    const req_bit: u8 = if (proof.original.header.operation == .delete) KA.delete else KA.write;
    if (!call.principal.allowsData(req_bit, proof.original.header.key.kind)) return error.Forbidden;

    const sschema = try self.retainSchema(proof.original.header.key.kind);
    defer sschema.release();
    const scoped_req_id = try scopeRequestId(self.allocator, call.principal.client, req_id);
    defer self.allocator.free(scoped_req_id);

    // Verify caller's proof original bytes hash to `proof.original_digest`.
    const orig_bytes = call.input[0 .. call.input.len - 32];
    const prep = try shard_codec.prepareSdkMutation(self.allocator, sschema, self.domain, scoped_req_id, orig_bytes, self.plan.max_input_bytes);
    defer self.allocator.free(prep.body_owned);
    if (!std.mem.eql(u8, &prep.item.request_digest, &proof.original_digest)) return error.InvalidInput;

    const digest = try ids.entityDigest(.{ .kind = proof.original.header.key.kind, .key = proof.original.header.key.key });
    const hash = std.mem.readInt(u64, digest[0..8], .big);
    var found: ?shard_state.IdempotencyRecord = null;
    var lookup_attempt: usize = 0;
    while (lookup_attempt < 2) : (lookup_attempt += 1) {
        self.raft_lock.lockUncancelable(self.io);
        const maybe_p = self.meta.lookupShard(proof.original.header.key.kind, hash);
        const shard_id = if (maybe_p) |p| p.shard_id else {
            self.raft_lock.unlock(self.io);
            return gw_output.Encoded.unresolved(out_env, req_id, limits);
        };
        const local_w = self.retainLiveLocalShardLocked(shard_id);
        self.raft_lock.unlock(self.io);

        if (local_w) |w| {
            defer self.releaseShardWorker(w);
            w.lock.lockUncancelable(self.io);
            found = w.engine.state.idempotency.get(scoped_req_id);
            w.lock.unlock(self.io);
            break;
        } else {
            if (cluster_query_rpc.remoteLookupIdempotency(self, shard_id, scoped_req_id)) |rec| {
                found = rec;
                break;
            } else |err| switch (err) {
                error.UnknownShard, error.ShardNotLocal, error.ShardUnavailable, error.RemoteRpcFailed => {
                    if (lookup_attempt == 0) {
                        cluster_control.syncMetaFromLeader(self);
                        continue;
                    }
                    return err;
                },
                else => return err,
            }
        }
    }

    if (found) |r| {
        if (!std.mem.eql(u8, &r.request_digest, &proof.original_digest)) return error.IdentityCollision;
        var inc32: [32]u8 = @splat(0);
        @memcpy(inc32[0..16], &r.incarnation);
        const applied = (r.tag == .applied);
        const rejection: wire.types.Rejection = switch (r.tag) {
            .applied => .missing,
            .rejected_existence => if (proof.original.header.existence == .missing) .already_present else .missing,
            .rejected_incarnation => .incarnation_mismatch,
            .rejected_revision => .revision_mismatch,
            .rejected_conflict => return error.IdentityCollision,
            .rejected_schema => return error.SchemaChanged,
            .rejected_frozen => return error.TopologyFrozen,
            .rejected_invalid_input => return error.InvalidInput,
        };
        return gw_output.Encoded.mutationDirect(
            out_env,
            req_id,
            applied,
            .{ .present = proof.original.header.operation != .delete, .incarnation = inc32, .revision = r.revision },
            rejection,
            r.request_digest,
            .{ .domain = self.domain, .sequence = r.hlc_ts },
            limits,
        );
    }
    return gw_output.Encoded.unresolved(out_env, req_id, limits);
}

fn computeQueryTopologyDigest(self: *ClusterNode, kinds: []const []const u8, rel_kinds: []const []const u8) ![32]u8 {
    var local_ids: std.ArrayList(u64) = .empty;
    defer local_ids.deinit(self.allocator);
    var meta_snap = blk_ms: {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        var sit = self.local_shards.iterator();
        while (sit.next()) |kv| {
            if (self.isLiveLocalShardLocked(kv.key_ptr.*, kv.value_ptr.*)) {
                try local_ids.append(self.allocator, kv.key_ptr.*);
            }
        }
        break :blk_ms try self.meta.clonePlacements(self.allocator);
    };
    defer meta_snap.deinit();
    return computeQueryTopologyDigestFromSnapshot(self, &meta_snap, local_ids.items, kinds, rel_kinds);
}

fn computeQueryTopologyDigestFromSnapshot(
    self: *ClusterNode,
    meta_snap: *const meta_state.MetaState,
    local_shard_ids: []const u64,
    kinds: []const []const u8,
    rel_kinds: []const []const u8,
) ![32]u8 {
    const Entry = struct {
        shard_id: u64,
        epoch: u64,
        range_first: u64,
        range_last: u64,
        is_local: u8,
    };
    var entries: std.ArrayList(Entry) = .empty;
    defer entries.deinit(self.allocator);

    var pit = meta_snap.placements.valueIterator();
    while (pit.next()) |p| {
        var matched = false;
        for (kinds) |k| if (std.mem.eql(u8, k, p.kind)) {
            matched = true;
            break;
        };
        if (!matched) {
            for (rel_kinds) |k| if (std.mem.eql(u8, k, p.kind)) {
                matched = true;
                break;
            };
        }
        if (!matched) continue;
        var is_loc: u8 = 0;
        for (local_shard_ids) |lid| if (lid == p.shard_id) {
            is_loc = 1;
            break;
        };
        try entries.append(self.allocator, .{
            .shard_id = p.shard_id,
            .epoch = p.epoch,
            .range_first = p.range_first,
            .range_last = p.range_last,
            .is_local = is_loc,
        });
    }
    std.mem.sort(Entry, entries.items, {}, struct {
        fn less(_: void, x: Entry, y: Entry) bool {
            return x.shard_id < y.shard_id;
        }
    }.less);

    // Hash canonical schema fingerprints for all participating `kinds` and
    // `rel_kinds` so `next_page` returns `StaleCursor` if `begin_schema` evolves
    // any participating kind between pages.
    var unique_kinds: std.ArrayList([]const u8) = .empty;
    defer unique_kinds.deinit(self.allocator);
    for (kinds) |k| {
        var dup = false;
        for (unique_kinds.items) |u| if (std.mem.eql(u8, u, k)) {
            dup = true;
            break;
        };
        if (!dup) try unique_kinds.append(self.allocator, k);
    }
    for (rel_kinds) |k| {
        var dup = false;
        for (unique_kinds.items) |u| if (std.mem.eql(u8, u, k)) {
            dup = true;
            break;
        };
        if (!dup) try unique_kinds.append(self.allocator, k);
    }
    std.mem.sort([]const u8, unique_kinds.items, {}, struct {
        fn less(_: void, x: []const u8, y: []const u8) bool {
            return std.mem.order(u8, x, y) == .lt;
        }
    }.less);

    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    for (entries.items) |e| {
        hasher.update(&std.mem.toBytes(std.mem.nativeToLittle(u64, e.shard_id)));
        hasher.update(&std.mem.toBytes(std.mem.nativeToLittle(u64, e.epoch)));
        hasher.update(&std.mem.toBytes(std.mem.nativeToLittle(u64, e.range_first)));
        hasher.update(&std.mem.toBytes(std.mem.nativeToLittle(u64, e.range_last)));
        hasher.update(&[_]u8{e.is_local});
    }
    {
        self.schema_lock.lockUncancelable(self.io);
        defer self.schema_lock.unlock(self.io);
        for (unique_kinds.items) |k| {
            hasher.update(&std.mem.toBytes(std.mem.nativeToLittle(u64, k.len)));
            hasher.update(k);
            if (self.schemas.get(k)) |s| {
                hasher.update(&s.fingerprint);
            } else {
                const zero_fp: [32]u8 = @splat(0);
                hasher.update(&zero_fp);
            }
        }
    }
    return hasher.finalResult();
}

fn retainNodeSchema(ctx: *anyopaque, kind: []const u8) anyerror!*@import("../source/schema.zig").Schema {
    const node: *ClusterNode = @ptrCast(@alignCast(ctx));
    return node.retainSchema(kind);
}

fn handleSearch(self: *ClusterNode, out_env: *envs.Environment, call: *const native_session.RequestContext, cancelled: *std.atomic.Value(bool), limits: gw_output.Limits) !*gw_output.Encoded {
    if (!call.principal.allowsAction(.read)) return error.Forbidden;
    var arena = std.heap.ArenaAllocator.init(self.allocator);
    defer arena.deinit();
    const aa = arena.allocator();

    var req = try wire.methods.readSearch(aa, call.input, self.domain);
    if ((req.source != null or req.highlight != null or req.explain) and
        (call.negotiated_features & wire.negotiation.Features.search_inspect) == 0)
    {
        return error.UnsupportedCapability;
    }
    try req.analytics.validateSlots(req.relations.slots.len);
    if (req.window) |win| {
        if (req.vector != null) return error.InvalidInput;
        try win.validate();
    }
    if (req.page) |po| {
        if (po.lifetime_ns == 0) return error.InvalidInput;
        if (req.limit == 0) return error.InvalidPageSize;
    }
    var empty_cluster_scope = false;
    if (req.kinds) |ks| {
        if (ks.len == 0) return error.InvalidInput;
        var unique_ks: std.ArrayList([]const u8) = .empty;
        var seen_ks: std.StringHashMapUnmanaged(void) = .empty;
        for (ks) |k| {
            if (k.len == 0 or !std.unicode.utf8ValidateSlice(k)) return error.InvalidEntityKind;
            if (!call.principal.allows(.read, k)) return error.Forbidden;
            if (!seen_ks.contains(k)) {
                try seen_ks.put(aa, k, {});
                try unique_ks.append(aa, k);
            }
        }
        self.schema_lock.lockUncancelable(self.io);
        for (unique_ks.items) |k| {
            if (!self.schemas.contains(k)) {
                self.schema_lock.unlock(self.io);
                return error.UnknownEntityKind;
            }
        }
        self.schema_lock.unlock(self.io);
        req.kinds = unique_ks.items;
    } else {
        var permitted: std.ArrayList([]const u8) = .empty;
        self.schema_lock.lockUncancelable(self.io);
        const total_schemas = self.schemas.count();
        var kit = self.schemas.keyIterator();
        while (kit.next()) |k| {
            if (call.principal.allows(.read, k.*)) {
                const duped = aa.dupe(u8, k.*) catch {
                    self.schema_lock.unlock(self.io);
                    return error.OutOfMemory;
                };
                permitted.append(aa, duped) catch {
                    self.schema_lock.unlock(self.io);
                    return error.OutOfMemory;
                };
            }
        }
        self.schema_lock.unlock(self.io);
        if (permitted.items.len == 0) {
            if (total_schemas != 0) return error.Forbidden;
            if (call.principal.kinds) |ak| {
                if (ak.len == 0) return error.Forbidden;
            }
            // Empty cluster (0 collections): short-circuit to `emptySearchOutput` directly
            // below so `hlc_query.executeSearch` is NEVER called with `req.kinds == null`
            // (eliminating any TOCTOU/RBAC bypass if a collection is added concurrently).
            empty_cluster_scope = true;
        } else {
            req.kinds = permitted.items;
        }
    }
    var rel_kinds: std.ArrayList([]const u8) = .empty;
    var rel_seen: std.StringHashMapUnmanaged(void) = .empty;
    var any_poly_target = false;
    for (req.relations.stages) |st| {
        if (st.target_kind.len != 0) {
            if (!call.principal.allows(.read, st.target_kind)) return error.Forbidden;
            if (!rel_seen.contains(st.target_kind)) {
                try rel_seen.put(aa, st.target_kind, {});
                try rel_kinds.append(aa, st.target_kind);
            }
        } else if (st.target_kinds.len != 0) {
            for (st.target_kinds) |tk| {
                if (!call.principal.allows(.read, tk)) return error.Forbidden;
                if (!rel_seen.contains(tk)) {
                    try rel_seen.put(aa, tk, {});
                    try rel_kinds.append(aa, tk);
                }
            }
        } else {
            any_poly_target = true;
        }
    }
    if (req.include.len != 0) {
        if (try @import("hlc_query_include.zig").collectIncludeTargetKinds(aa, req.include, &rel_seen, &rel_kinds)) {
            any_poly_target = true;
        }
        for (rel_kinds.items) |rk| {
            if (!call.principal.allows(.read, rk)) return error.Forbidden;
        }
    }
    if (rel_kinds.items.len != 0 or any_poly_target) {
        self.schema_lock.lockUncancelable(self.io);
        defer self.schema_lock.unlock(self.io);
        for (rel_kinds.items) |rk| {
            if (!self.schemas.contains(rk)) return error.UnknownEntityKind;
        }
        if (any_poly_target) {
            var sit = self.schemas.keyIterator();
            while (sit.next()) |kp| {
                if (call.principal.allows(.read, kp.*) and !rel_seen.contains(kp.*)) {
                    try rel_seen.put(aa, kp.*, {});
                    try rel_kinds.append(aa, try aa.dupe(u8, kp.*));
                }
            }
        }
    }

    const permitted_read_kinds: ?[]const []const u8 = if (req.relations.stages.len != 0 or req.include.len != 0)
        try collectPermittedReadKinds(self, aa, call.principal)
    else
        null;

    var topo_digest: [32]u8 = @splat(0);
    var pins: std.ArrayList(hlc_query_types.PinnedShard) = .empty;
    var owned_pins: ?[]hlc_query_types.PinnedShard = null;
    var pins_transferred = false;
    defer if (!pins_transferred) {
        if (owned_pins) |op| {
            for (op) |p| p.gen.release();
            self.allocator.free(op);
        } else {
            for (pins.items) |p| p.gen.release();
            pins.deinit(self.allocator);
        }
    };

    var active_lease: ?ClusterNode.QueryRouteLease = null;
    defer if (active_lease) |*ql| ql.release();

    var out: hlc_query_types.SearchOutput = blk_exec: {
        if (empty_cluster_scope) {
            try req.analytics.validate();
            if (req.source) |sf| try sf.validate();
            if (req.highlight) |hl| try hl.validate();
            if (!req.relations.empty()) try req.relations.validate(aa);
            if (req.agg_tree.len != 0) try wire.types.search_agg_tree.validateRequests(req.agg_tree);
            if (req.inner_hits.len != 0) try wire.types.search_nested_hits.validateSpecs(req.inner_hits);
            if (!req.retrieve_ext.empty()) {
                const expected_branches: ?usize = if (req.window) |w| w.branches.len else if (req.vector != null) 1 else return error.InvalidSearchRequest;
                if (req.retrieve_ext.mmr != null and req.analytics.collapse != null) return error.InvalidSearchRequest;
                try wire.types.search_retrieve_ext.validate(req.retrieve_ext, expected_branches);
            }
            if (req.page != null) {
                var empty_meta = meta_state.MetaState.init(self.allocator);
                defer empty_meta.deinit();
                topo_digest = try computeQueryTopologyDigestFromSnapshot(self, &empty_meta, &.{}, &.{}, rel_kinds.items);
            }
            var empty_out = try hlc_query.emptySearchOutput(self.allocator, 0, req.analytics);
            errdefer empty_out.deinit();
            if (req.agg_tree.len != 0) {
                var empty_meta_at = meta_state.MetaState.init(self.allocator);
                defer empty_meta_at.deinit();
                const at_out = try @import("hlc_query_agg_tree.zig").executeAggTree(self.allocator, .{
                    .io = self.io,
                    .meta = &empty_meta_at,
                    .router = &self.router,
                    .local_shards = &.{},
                }, 0, &.{}, req.agg_tree, null);
                empty_out.agg_tree_arena = at_out.arena;
                empty_out.agg_tree = at_out.nodes;
            }
            if (req.window != null or (req.vector != null and !req.retrieve_ext.empty())) {
                empty_out.window = .{ .candidates = 0, .ann_segments = 0, .exact_segments = 0, .fallback_segments = 0, .visited_nodes = 0, .distance_evaluations = 0 };
            }
            break :blk_exec empty_out;
        }
        var attempt: usize = 0;
        while (true) : (attempt += 1) {
            if (active_lease) |*old_ql| {
                old_ql.release();
                active_lease = null;
            }
            // Retain lock-free-of-`raft_lock` immutable `RouteMetaSnap` + retained local
            // `*ShardWorker`s / `ShardHandle`s under ONE `leader_lock` acquisition.
            var local_ids: std.ArrayList(u64) = .empty;
            defer local_ids.deinit(self.allocator);
            active_lease = try self.acquireQueryRouteLease(if (req.page != null) &local_ids else null);
            const ql = &active_lease.?;
            const captured_topo_epoch = ql.route_snap.meta.topology_epoch;

            if (req.page != null) {
                topo_digest = try computeQueryTopologyDigestFromSnapshot(self, &ql.route_snap.meta, local_ids.items, req.kinds orelse &.{}, rel_kinds.items);
            }

            const is_window_req = req.window != null or (req.vector != null and !req.retrieve_ext.empty());
            const needs_inspect = hlc_query.needsInspect(req.source, req.highlight, req.explain, req.inner_hits) or req.include.len != 0;
            const qenv = hlc_query_types.ExecutionEnv{
                .router = &self.router,
                .meta = &ql.route_snap.meta,
                .local_shards = ql.handles.items,
                .remote_rpc = cluster_query_rpc.remoteRpc(self),
                .waiter = cluster_query_rpc.waiter(self),
                .similarities = self.similarities.entries,
                .models = &self.models,
                .schema_ctx = self,
                .retain_schema = retainNodeSchema,
                .local_exec = self.work_exec,
                .busy_exec = self.cpu_exec,
                .cancelled = cancelled,
                .pin_out = if (req.page != null and (!is_window_req or needs_inspect)) &pins else null,
                .freeze_window = req.page != null and is_window_req,
                .permitted_kinds = permitted_read_kinds,
                .io = self.io,
                .deadline_ns = call.deadline,
                .join_latency_hist = &self.join_latency_hist,
            };

            if (hlc_query.executeSearch(self.allocator, qenv, req)) |res| {
                break :blk_exec res;
            } else |err| switch (err) {
                error.UnknownShard, error.ShardNotLocal, error.ShardUnavailable, error.RemoteRpcFailed, error.IncompleteCoverage, error.SnapshotNotReady, error.StaleSnapshot => {
                    if (attempt < 3) {
                        for (pins.items) |p| p.gen.release();
                        pins.clearRetainingCapacity();
                        cluster_control.syncMetaFromLeader(self);
                        const new_epoch = blk_ep: {
                            self.raft_lock.lockUncancelable(self.io);
                            defer self.raft_lock.unlock(self.io);
                            break :blk_ep self.meta.topology_epoch;
                        };
                        if (new_epoch != captured_topo_epoch) continue;
                        if (err == error.StaleSnapshot or err == error.SnapshotNotReady) {
                            switch (req.mode) {
                                .nrt => req.mode = .fresh,
                                .fresh => {},
                                .at_least => |wv| {
                                    _ = try self.raft_host.clock.observe(wv.sequence);
                                    req.mode = .fresh;
                                },
                            }
                            continue;
                        }
                    }
                    return err;
                },
                else => return err,
            }
        }
    };
    defer out.deinit();

    const wire_hits = try aa.alloc(wire.types.Hit, out.hits.len);
    const inc_links = if (out.included) |inc| inc.hit_links else &.{};
    for (out.hits, wire_hits, 0..) |h, *wh, hi| {
        wh.* = .{
            .kind = h.kind,
            .key = h.key,
            .score = h.score,
            .sort = h.sort,
            .values = h.values,
            .collapse_key = h.collapse_key,
            .source_json = h.source_json,
            .highlights = h.highlights,
            .explanation = h.explanation,
            .links = if (hi < inc_links.len) inc_links[hi] else &.{},
            .inner_hits = h.inner_hits,
        };
    }

    if (req.page) |po| {
        const tok = try self.page_store.reserveToken();
        const encoded = try gw_output.Encoded.searchDirect(out_env, .{
            .view = out.read_ts,
            .cut = out.read_ts,
            .count = out.total_count,
            .count_exact = out.count_exact,
            .hits = wire_hits,
            .aggregates = out.aggregates,
            .agg_tree = out.agg_tree,
            .suggestions = out.suggestions,
            .page = .{ .cursor = &tok, .sequence = 1 },
            .window = out.window,
            .included = out.included,
            .select_names = req.select_names,
            .agg_names = req.agg_names,
        }, limits);
        errdefer encoded.destroy();

        owned_pins = try pins.toOwnedSlice(self.allocator);
        var pinned_workers_list: std.ArrayList(*ShardWorker) = .empty;
        var owned_pinned_workers: ?[]*ShardWorker = null;
        var workers_transferred = false;
        defer if (!workers_transferred) {
            if (owned_pinned_workers) |ow| {
                for (ow) |w| self.releaseShardWorker(w);
                self.allocator.free(ow);
            } else {
                for (pinned_workers_list.items) |w| self.releaseShardWorker(w);
                pinned_workers_list.deinit(self.allocator);
            }
        };
        if (active_lease) |*ql| {
            for (owned_pins.?) |p| {
                for (ql.workers.items) |w| {
                    if (w.shard_id == p.shard_id) {
                        const rw = w.retain();
                        pinned_workers_list.append(self.allocator, rw) catch |err| {
                            self.releaseShardWorker(rw);
                            return err;
                        };
                        break;
                    }
                }
            }
        }
        owned_pinned_workers = try pinned_workers_list.toOwnedSlice(self.allocator);

        var frozen_win: ?page_store_mod.FrozenWindow = null;
        var fw_transferred = false;
        defer if (!fw_transferred) {
            if (frozen_win) |*fw| fw.deinit(self.allocator);
        };
        if (req.window != null or (req.vector != null and !req.retrieve_ext.empty())) {
            frozen_win = .{
                .hits = out.frozen_hits,
                .agg_arena = out.agg_arena,
                .aggregates = out.aggregates,
                .agg_tree_arena = out.agg_tree_arena,
                .agg_tree = out.agg_tree,
                .suggestions = out.suggestions,
                .window = out.window.?,
                .byte_estimate = page_store_mod.FrozenWindow.estimateBytes(out.frozen_hits, out.aggregates, out.agg_tree, out.suggestions),
            };
            out.frozen_hits = &.{};
            out.agg_arena = null;
            out.aggregates = &.{};
            out.agg_tree_arena = null;
            out.agg_tree = &.{};
            out.suggestions = &.{};
        }

        const initial_sent: usize = if (req.analytics.collapse != null)
            hlc_query.countCollapsedSearchHits(out.hits)
        else
            out.hits.len;

        var first_boundary: ?page_store_mod.OwnedBoundary = if (supportsKeysetPagination(self, req) and out.hits.len != 0)
            try page_store_mod.OwnedBoundary.fromHit(self.allocator, out.hits[out.hits.len - 1], req.analytics.order)
        else
            null;
        var boundary_transferred = false;
        defer if (!boundary_transferred) {
            if (first_boundary) |*fb| fb.deinit(self.allocator);
        };

        try self.page_store.registerWithWindowAndWorkers(
            tok,
            call.principal.client,
            req.kinds orelse &.{},
            rel_kinds.items,
            call.input,
            out.read_ts,
            topo_digest,
            out.total_count,
            req.limit,
            initial_sent,
            encoded.body orelse &.{},
            po.lifetime_ns,
            owned_pins.?,
            owned_pinned_workers.?,
            frozen_win,
            first_boundary,
        );
        pins_transferred = true;
        workers_transferred = true;
        fw_transferred = true;
        boundary_transferred = true;
        return encoded;
    }

    return gw_output.Encoded.searchDirect(out_env, .{
        .view = out.read_ts,
        .cut = out.read_ts,
        .count = out.total_count,
        .count_exact = out.count_exact,
        .hits = wire_hits,
        .aggregates = out.aggregates,
        .agg_tree = out.agg_tree,
        .suggestions = out.suggestions,
        .window = out.window,
        .included = out.included,
        .select_names = req.select_names,
        .agg_names = req.agg_names,
    }, limits);
}

/// Keyset (`qenv.after`) pagination eligibility.
/// Bypasses `window` (already served `O(1)` from `frozen_window`), `collapse` (group-sliced),
/// and multi-kind queries ordering with unprojected schema-dependent `.point`/`.json` fields
/// (including `.auto` fields resolving to `.point`/`.json` on any target kind) whose per-kind
/// `dimensions`/`json_options` may differ or be absent on sibling kinds.
fn supportsKeysetPagination(self: *ClusterNode, req: wire.types.Search) bool {
    if (req.window != null or (req.vector != null and !req.retrieve_ext.empty()) or req.analytics.collapse != null) return false;
    const kinds = req.kinds orelse return false;
    if (kinds.len > 1 and req.analytics.order.len != 0) {
        for (req.analytics.fields) |f| {
            if (f.json != null or f.spatial != null) continue;
            switch (f.kind) {
                .point, .i64_point, .u64_point, .json => return false,
                .auto => {
                    for (kinds) |k| {
                        const sch = self.retainSchema(k) catch return false;
                        defer sch.release();
                        const ns = sch.native.borrow();
                        const fid = ns.fieldByName(f.name) orelse continue;
                        if (fid >= sch.user_fields) continue;
                        switch (ns.field(fid).type) {
                            .point, .i64_point, .u64_point, .json => return false,
                            else => {},
                        }
                    }
                },
                else => {},
            }
        }
    }
    return true;
}

fn handleNextPage(self: *ClusterNode, out_env: *envs.Environment, call: *const native_session.RequestContext, cancelled: *std.atomic.Value(bool), limits: gw_output.Limits) !*gw_output.Encoded {
    if (!call.principal.allowsAction(.read)) return error.Forbidden;
    const pr = try wire.methods.readPage(call.input, false);
    const decision = try self.page_store.beginNextPage(pr.cursor, call.principal, pr.sequence, pr.size, cancelled);
    switch (decision) {
        .replay => |raw_body| {
            defer self.allocator.free(raw_body);
            return gw_output.Encoded.rawObserved(out_env, raw_body, limits);
        },
        .execute => |exec| {
            const entry = exec.entry;
            defer entry.release();
            var after_owned = exec.after;
            defer if (after_owned) |*ab| ab.deinit(self.allocator);
            const after_view: ?search_values.Boundary = if (after_owned) |*ab| ab.asBoundary() else null;

            const result = executeNextPageInner(self, out_env, entry, call.principal, exec.skip, exec.size, exec.sequence, exec.exhausted, after_view, cancelled, limits) catch |err| {
                const is_stale = switch (err) {
                    error.StaleCursor, error.StaleSnapshot, error.SnapshotNotReady, error.UnknownShard, error.ShardNotLocal, error.IncompleteCoverage, error.EmptyReadScope => true,
                    else => false,
                };
                const mapped: anyerror = if (is_stale) error.StaleCursor else err;
                self.page_store.abortNextPage(entry, mapped, is_stale);
                return mapped;
            };
            return result;
        },
    }
}

fn collectPermittedReadKinds(self: *ClusterNode, aa: A, principal: @import("../gateway/configuration.zig").Principal) ![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    self.schema_lock.lockUncancelable(self.io);
    defer self.schema_lock.unlock(self.io);
    var kit = self.schemas.keyIterator();
    while (kit.next()) |k| {
        if (principal.allows(.read, k.*)) {
            try out.append(aa, try aa.dupe(u8, k.*));
        }
    }
    return out.items;
}

fn collectPinnedLocalShardHandlesLocked(
    self: *ClusterNode,
    pins: []const hlc_query_types.PinnedShard,
    retained_workers: *std.ArrayList(*ShardWorker),
    handles: *std.ArrayList(hlc_query_types.ShardHandle),
) !void {
    var sit = self.local_shards.iterator();
    while (sit.next()) |kv| {
        const sid = kv.key_ptr.*;
        var pinned: ?*Generation = null;
        var pinned_epoch: ?u64 = null;
        for (pins) |p| {
            if (p.shard_id == sid) {
                pinned = p.gen;
                pinned_epoch = p.body_install_epoch;
                break;
            }
        }
        const w_raw = kv.value_ptr.*;
        if (pinned == null and !self.isLiveLocalShardLocked(sid, w_raw)) continue;
        const w = w_raw.retain();
        retained_workers.append(self.allocator, w) catch |err| {
            self.releaseShardWorkerDeferred(w);
            return err;
        };
        try handles.append(self.allocator, w.shardHandlePinned(pinned, pinned_epoch));
    }
}

fn executeNextPageInner(
    self: *ClusterNode,
    out_env: *envs.Environment,
    entry: *page_store_mod.PageEntry,
    principal: @import("../gateway/configuration.zig").Principal,
    skip: usize,
    size: u64,
    sequence: u64,
    exhausted: bool,
    after: ?search_values.Boundary,
    cancelled: *std.atomic.Value(bool),
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    var arena = std.heap.ArenaAllocator.init(self.allocator);
    defer arena.deinit();
    const aa = arena.allocator();
    const permitted_read_kinds = try collectPermittedReadKinds(self, aa, principal);

    // Verify participating shard topology & local mounts have not drifted since Page 1.
    const cur_topo = try computeQueryTopologyDigest(self, entry.kinds, entry.relation_target_kinds);
    if (!std.mem.eql(u8, &cur_topo, &entry.topology_digest)) return error.StaleCursor;

    var req = try wire.methods.readSearch(aa, entry.raw_request, self.domain);
    if (req.kinds == null and entry.kinds.len != 0) {
        const ks = try aa.alloc([]const u8, entry.kinds.len);
        for (entry.kinds, ks) |k, *dst| dst.* = k;
        req.kinds = ks;
    }

    const want = std.math.cast(usize, size) orelse return error.InvalidPageSize;
    const want_end = std.math.add(usize, skip, want) catch return error.InvalidPageSize;
    const total_usize = std.math.cast(usize, entry.total_count) orelse std.math.maxInt(usize);

    // Frozen candidate-window cursor (`req.window != null`): slice directly from
    // the immutable post-rerank window captured on Page 1 — NEVER re-executing ANN
    // or re-invoking versioned model callbacks (`client-protocol.md L245`).
    if (entry.frozen_window) |fw| {
        const fw_slice: hlc_query.CollapsedSlice = if (req.analytics.collapse != null)
            hlc_query.sliceCollapsedSearchHits(fw.hits, skip, want)
        else blk_ns: {
            const st = @min(skip, fw.hits.len);
            const en = @min(want_end, fw.hits.len);
            break :blk_ns .{ .start = st, .end = en, .groups = en - st };
        };
        const page_hits = fw.hits[fw_slice.start..fw_slice.end];
        if (page_hits.len > limits.body_bytes / 12) return error.ResponseTooLarge;
        var hydrated_hits: ?[]hlc_query_types.SearchHit = null;
        defer if (hydrated_hits) |hh| hlc_query_types.freeSearchHits(self.allocator, hh);
        var inc_arena_fw: ?*std.heap.ArenaAllocator = null;
        defer if (inc_arena_fw) |ar| {
            ar.deinit();
            self.allocator.destroy(ar);
        };
        var inc_table_fw: ?@import("../../protocol/search/include.zig").Table = null;

        const need_fw_inspect = hlc_query.needsInspect(req.source, req.highlight, req.explain, req.inner_hits);
        const active_hits: []const hlc_query_types.SearchHit = if ((need_fw_inspect or req.include.len != 0) and page_hits.len != 0) blk_hf: {
            var handles: std.ArrayList(hlc_query_types.ShardHandle) = .empty;
            defer handles.deinit(self.allocator);
            var retained_workers: std.ArrayList(*ShardWorker) = .empty;
            defer {
                for (retained_workers.items) |rw| self.releaseShardWorker(rw);
                retained_workers.deinit(self.allocator);
            }
            var meta_snap = blk_ms: {
                self.raft_lock.lockUncancelable(self.io);
                defer self.raft_lock.unlock(self.io);
                try collectPinnedLocalShardHandlesLocked(self, entry.pins, &retained_workers, &handles);
                break :blk_ms try self.meta.clonePlacements(self.allocator);
            };
            defer meta_snap.deinit();

            const qenv = hlc_query_types.ExecutionEnv{
                .router = &self.router,
                .meta = &meta_snap,
                .local_shards = handles.items,
                .remote_rpc = cluster_query_rpc.remoteRpc(self),
                .waiter = cluster_query_rpc.waiter(self),
                .similarities = self.similarities.entries,
                .models = &self.models,
                .schema_ctx = self,
                .retain_schema = retainNodeSchema,
                .local_exec = self.work_exec,
                .busy_exec = self.cpu_exec,
                .cancelled = cancelled,
                .exact_read_ts = entry.read_ts,
                .permitted_kinds = permitted_read_kinds,
                .io = self.io,
                .join_latency_hist = &self.join_latency_hist,
            };
            const out_slice: []const hlc_query_types.SearchHit = if (need_fw_inspect) blk_cl: {
                const cloned = try hlc_query_types.cloneSearchHits(self.allocator, page_hits);
                hydrated_hits = cloned;
                try hlc_query.hydrateFrozenWindowPage(self.allocator, qenv, entry.read_ts, cloned, req);
                break :blk_cl cloned;
            } else page_hits;
            if (req.include.len != 0) {
                const inc_res = try @import("hlc_query_include.zig").hydrateIncludesAt(self.allocator, qenv, entry.read_ts, out_slice, req.include, hlc_query.evaluateStageFilter);
                inc_arena_fw = inc_res.arena;
                inc_table_fw = inc_res.table;
            }
            break :blk_hf out_slice;
        } else page_hits;

        const wire_hits = try aa.alloc(wire.types.Hit, active_hits.len);
        const fw_links = if (inc_table_fw) |inc| inc.hit_links else &.{};
        for (active_hits, wire_hits, 0..) |h, *wh, hi| {
            wh.* = .{
                .kind = h.kind,
                .key = h.key,
                .score = h.score,
                .sort = h.sort,
                .values = h.values,
                .collapse_key = h.collapse_key,
                .source_json = h.source_json,
                .highlights = h.highlights,
                .explanation = h.explanation,
                .links = if (hi < fw_links.len) fw_links[hi] else &.{},
                .inner_hits = h.inner_hits,
            };
        }
        const encoded = try gw_output.Encoded.searchDirect(out_env, .{
            .view = entry.read_ts,
            .cut = entry.read_ts,
            .count = entry.total_count,
            .hits = wire_hits,
            .aggregates = fw.aggregates,
            .agg_tree = fw.agg_tree,
            .suggestions = fw.suggestions,
            .page = .{ .cursor = &entry.token, .sequence = sequence },
            .window = fw.window,
            .included = inc_table_fw,
            .select_names = req.select_names,
            .agg_names = req.agg_names,
        }, limits);
        errdefer encoded.destroy();
        try self.page_store.finishNextPage(entry, sequence, size, fw_slice.groups, encoded.body orelse &.{});
        return encoded;
    }

    // Empty-cluster cursor (`entry.kinds.len == 0`): return an empty snapshot page directly
    // without ever invoking `hlc_query.executeSearch` with `req.kinds == null` (prevents
    // expanding newly created collections on `next_page` with zero RBAC filtering).
    if (entry.kinds.len == 0) {
        var empty_out = try hlc_query.emptySearchOutput(self.allocator, entry.read_ts, req.analytics);
        defer empty_out.deinit();
        if (req.agg_tree.len != 0) {
            var empty_meta_at = meta_state.MetaState.init(self.allocator);
            defer empty_meta_at.deinit();
            const at_out = try @import("hlc_query_agg_tree.zig").executeAggTree(self.allocator, .{
                .io = self.io,
                .meta = &empty_meta_at,
                .router = &self.router,
                .local_shards = &.{},
            }, entry.read_ts, &.{}, req.agg_tree, null);
            empty_out.agg_tree_arena = at_out.arena;
            empty_out.agg_tree = at_out.nodes;
        }
        const encoded = try gw_output.Encoded.searchDirect(out_env, .{
            .view = entry.read_ts,
            .cut = entry.read_ts,
            .count = 0,
            .hits = &.{},
            .aggregates = empty_out.aggregates,
            .agg_tree = empty_out.agg_tree,
            .suggestions = empty_out.suggestions,
            .page = .{ .cursor = &entry.token, .sequence = sequence },
            .select_names = req.select_names,
            .agg_names = req.agg_names,
        }, limits);
        errdefer encoded.destroy();
        try self.page_store.finishNextPage(entry, sequence, size, 0, encoded.body orelse &.{});
        return encoded;
    }

    const past_end = skip >= total_usize or exhausted;

    // Fast-path when cursor is already exhausted (or past `total_count`) and no aggregates/suggestions are requested.
    if (past_end and req.analytics.aggregates.len == 0 and req.agg_tree.len == 0 and req.analytics.suggests.len == 0) {
        const encoded = try gw_output.Encoded.searchDirect(out_env, .{
            .view = entry.read_ts,
            .cut = entry.read_ts,
            .count = entry.total_count,
            .hits = &.{},
            .aggregates = &.{},
            .page = .{ .cursor = &entry.token, .sequence = sequence },
        }, limits);
        errdefer encoded.destroy();
        try self.page_store.finishNextPage(entry, sequence, size, 0, encoded.body orelse &.{});
        return encoded;
    }

    // Early response-budget guard: each wire Hit is >= 12 bytes (`methods.zig`),
    // preventing full-corpus fanout when `want` cannot fit in `limits.body_bytes`.
    const expected_hits = if (past_end) 0 else @min(want, total_usize - skip);
    if (expected_hits > limits.body_bytes / 12) return error.ResponseTooLarge;

    // Use keyset cursor pruning (`qenv.after`) when eligible so per-shard heaps,
    // wire RPC replies, and coordinator merges stay bounded at `O(expected_hits)` at any depth (`ZS-327`).
    const keyset_eligible = supportsKeysetPagination(self, req);
    const use_keyset = (after != null and keyset_eligible and !past_end);

    // `executeNextPageInner` fetches from an existing cursor (not opening a new one):
    // clear `req.page` so trailing empty pages (`past_end` -> `req.limit = 0` for
    // aggregates/suggestions) pass `Search.validate`, while forcing `req.exact_count = true`
    // for the `out.total_count != entry.total_count` drift check below.
    req.page = null;
    req.exact_count = true;
    req.limit = if (past_end) 0 else if (use_keyset) expected_hits else @min(want_end, total_usize);

    var handles: std.ArrayList(hlc_query_types.ShardHandle) = .empty;
    defer handles.deinit(self.allocator);
    var retained_workers: std.ArrayList(*ShardWorker) = .empty;
    defer {
        for (retained_workers.items) |rw| self.releaseShardWorker(rw);
        retained_workers.deinit(self.allocator);
    }
    var meta_snap = blk_ms: {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        try collectPinnedLocalShardHandlesLocked(self, entry.pins, &retained_workers, &handles);
        break :blk_ms try self.meta.clonePlacements(self.allocator);
    };
    defer meta_snap.deinit();

    const qenv = hlc_query_types.ExecutionEnv{
        .router = &self.router,
        .meta = &meta_snap,
        .local_shards = handles.items,
        .remote_rpc = cluster_query_rpc.remoteRpc(self),
        .waiter = cluster_query_rpc.waiter(self),
        .similarities = self.similarities.entries,
        .models = &self.models,
        .schema_ctx = self,
        .retain_schema = retainNodeSchema,
        .local_exec = self.work_exec,
        .busy_exec = self.cpu_exec,
        .cancelled = cancelled,
        .exact_read_ts = entry.read_ts,
        .after = if (use_keyset) after else null,
        .hydrate_skip = if (use_keyset) 0 else skip,
        .permitted_kinds = permitted_read_kinds,
        .io = self.io,
        .join_latency_hist = &self.join_latency_hist,
    };

    const orig_include = req.include;
    req.include = &.{};
    var out = try hlc_query.executeSearch(self.allocator, qenv, req);
    defer out.deinit();

    // Guard against any silent snapshot drift across remote shards.
    if (out.total_count != entry.total_count) return error.StaleCursor;

    const page_slice: hlc_query.CollapsedSlice = if (req.analytics.collapse != null)
        hlc_query.sliceCollapsedSearchHits(out.hits, skip, want)
    else if (use_keyset) blk_ks: {
        const en = @min(want, out.hits.len);
        break :blk_ks .{ .start = 0, .end = en, .groups = en };
    } else blk_ps: {
        const st = @min(skip, out.hits.len);
        const en = @min(want_end, out.hits.len);
        break :blk_ps .{ .start = st, .end = en, .groups = en - st };
    };
    const page_hits = out.hits[page_slice.start..page_slice.end];
    if (page_hits.len > limits.body_bytes / 12) return error.ResponseTooLarge;

    var inc_arena_np: ?*std.heap.ArenaAllocator = null;
    defer if (inc_arena_np) |ar| {
        ar.deinit();
        self.allocator.destroy(ar);
    };
    var inc_table_np: ?@import("../../protocol/search/include.zig").Table = null;
    if (orig_include.len != 0 and page_hits.len != 0) {
        const inc_res = try @import("hlc_query_include.zig").hydrateIncludesAt(self.allocator, qenv, entry.read_ts, page_hits, orig_include, hlc_query.evaluateStageFilter);
        inc_arena_np = inc_res.arena;
        inc_table_np = inc_res.table;
    }

    const wire_hits = try aa.alloc(wire.types.Hit, page_hits.len);
    const np_links = if (inc_table_np) |inc| inc.hit_links else &.{};
    for (page_hits, wire_hits, 0..) |h, *wh, hi| {
        wh.* = .{
            .kind = h.kind,
            .key = h.key,
            .score = h.score,
            .sort = h.sort,
            .values = h.values,
            .collapse_key = h.collapse_key,
            .source_json = h.source_json,
            .highlights = h.highlights,
            .explanation = h.explanation,
            .links = if (hi < np_links.len) np_links[hi] else &.{},
            .inner_hits = h.inner_hits,
        };
    }

    const encoded = try gw_output.Encoded.searchDirect(out_env, .{
        .view = entry.read_ts,
        .cut = entry.read_ts,
        .count = entry.total_count,
        .hits = wire_hits,
        .aggregates = out.aggregates,
        .agg_tree = out.agg_tree,
        .suggestions = out.suggestions,
        .page = .{ .cursor = &entry.token, .sequence = sequence },
        .included = inc_table_np,
        .select_names = req.select_names,
        .agg_names = req.agg_names,
    }, limits);
    errdefer encoded.destroy();

    var next_boundary: ?page_store_mod.OwnedBoundary = if (keyset_eligible and page_hits.len != 0)
        try page_store_mod.OwnedBoundary.fromHit(self.allocator, page_hits[page_hits.len - 1], req.analytics.order)
    else
        null;
    var boundary_transferred = false;
    defer if (!boundary_transferred) {
        if (next_boundary) |*nb| nb.deinit(self.allocator);
    };

    try self.page_store.finishNextPageWithBoundary(entry, sequence, size, page_slice.groups, encoded.body orelse &.{}, next_boundary);
    boundary_transferred = true;
    return encoded;
}

fn handleClosePage(self: *ClusterNode, out_env: *envs.Environment, call: *const native_session.RequestContext, limits: gw_output.Limits) !*gw_output.Encoded {
    if (!call.principal.allowsAction(.read)) return error.Forbidden;
    const pr = try wire.methods.readPage(call.input, true);
    try self.page_store.closePage(pr.cursor, call.principal);
    return gw_output.Encoded.emptyObserved(out_env, limits);
}

fn handleGetEntity(self: *ClusterNode, out_env: *envs.Environment, call: *const native_session.RequestContext, cancelled: *std.atomic.Value(bool), limits: gw_output.Limits) !*gw_output.Encoded {
    if (!call.principal.allowsAction(.read)) return error.Forbidden;
    var arena = std.heap.ArenaAllocator.init(self.allocator);
    defer arena.deinit();
    const aa = arena.allocator();

    const req = try wire.methods.readGetEntity(aa, call.input, self.domain);
    if (!call.principal.allows(.read, req.key.kind)) return error.Forbidden;

    {
        self.schema_lock.lockUncancelable(self.io);
        const known = self.schemas.contains(req.key.kind);
        self.schema_lock.unlock(self.io);
        if (!known) return error.UnknownEntityKind;
    }

    const filter = req.source orelse wire.types.SourceFilter{};
    try filter.validate();

    const digest = try ids.entityDigest(.{ .kind = req.key.kind, .key = req.key.key });
    const hash = std.mem.readInt(u64, digest[0..8], .big);

    var mode: hlc_snapshot.ReadMode = switch (req.mode) {
        .nrt => .nrt,
        .fresh => .fresh,
        .at_least => |wv| .{ .at_least = wv.sequence },
    };

    var attempt: usize = 0;
    while (true) : (attempt += 1) {
        if (cancelled.load(.acquire)) return error.Cancelled;

        var captured_topo_epoch: u64 = 0;
        var shard_id: u64 = 0;
        var has_placement = false;
        var local_handle: ?hlc_query_types.ShardHandle = null;
        var retained_worker: ?*ShardWorker = null;
        defer if (retained_worker) |rw| self.releaseShardWorker(rw);
        const route_snap = blk_rs: {
            self.leader_lock.lockUncancelable(self.io);
            defer self.leader_lock.unlock(self.io);
            const snap = if (self.route_meta_snap) |rms| rms.retain() else return error.ShardUnavailable;
            captured_topo_epoch = snap.meta.topology_epoch;
            for (self.route_cache.items) |re| {
                if (std.mem.eql(u8, re.kind, req.key.kind) and hash >= re.range_first and hash <= re.range_last) {
                    shard_id = re.shard_id;
                    has_placement = true;
                    if (re.local_worker) |w| {
                        retained_worker = w.retain();
                        local_handle = retained_worker.?.shardHandle();
                    }
                    break;
                }
            }
            break :blk_rs snap;
        };
        defer route_snap.release();
        const meta_snap = &route_snap.meta;

        const PairOut = struct {
            read_ts: hlc.Timestamp,
            pg: inspect_source.PointGetResult,
        };

        // Plan strictly from `shard_id`'s single placement & `closed_ts` inside
        // the retryable block, never poisoned by sibling shards.
        const exec_res: anyerror!PairOut = blk_exec: {
            if (!has_placement) break :blk_exec error.UnknownShard;
            const plan = self.router.planShardRead(meta_snap, shard_id, mode) catch |err| break :blk_exec err;
            const read_ts = plan.read_ts;
            if (local_handle) |sh| {
                if (plan.wait_for_closed) {
                    const wait_ns = remainingTimeoutNs(self, call.deadline, 5 * std.time.ns_per_s) catch |err| break :blk_exec err;
                    cluster_query_rpc.waiter(self).wait_closed(self, shard_id, read_ts, wait_ns) catch |err| break :blk_exec err;
                }
                const gen = switch (sh.acquireGenerationAt(read_ts) catch |err| break :blk_exec err) {
                    .ready => |g| g,
                    .wait => break :blk_exec error.SnapshotNotReady,
                    .stale => break :blk_exec error.StaleSnapshot,
                };
                defer gen.release();
                var pscope = exec_rt.Scope{ .cancelled = cancelled, .max_work = 64 * 1024 * 1024, .local_only = true };
                pscope.enterWithParent(null);
                defer pscope.leave();
                const pg = inspect_source.readEntityFromGenerationAt(
                    self.allocator,
                    gen,
                    sh.bodyReader(),
                    .{ .kind = req.key.kind, .key = req.key.key },
                    filter,
                    hlc.physicalMs(read_ts),
                ) catch |err| break :blk_exec err;
                break :blk_exec .{ .read_ts = read_ts, .pg = pg };
            } else {
                const timeout_ns = remainingTimeoutNs(self, call.deadline, 10 * std.time.ns_per_s) catch |err| break :blk_exec err;
                const pg = cluster_query_rpc.remotePointGet(
                    self,
                    self.allocator,
                    shard_id,
                    read_ts,
                    .{ .kind = req.key.kind, .key = req.key.key },
                    filter,
                    timeout_ns,
                    cancelled,
                ) catch |err| break :blk_exec err;
                break :blk_exec .{ .read_ts = read_ts, .pg = pg };
            }
        };

        if (exec_res) |pair_val| {
            var pg = pair_val.pg;
            defer pg.deinit(self.allocator);
            return gw_output.Encoded.entityDirect(out_env, .{
                .found = pg.found,
                .view = pair_val.read_ts,
                .cut = pair_val.read_ts,
                .entity = pg.entity,
                .source_json = pg.source_json,
            }, limits);
        } else |err| switch (err) {
            error.UnknownShard, error.ShardNotLocal, error.ShardUnavailable, error.RemoteRpcFailed, error.IncompleteCoverage, error.SnapshotNotReady, error.StaleSnapshot => {
                if (attempt < 3) {
                    cluster_control.syncMetaFromLeader(self);
                    const new_epoch = blk_ep: {
                        self.raft_lock.lockUncancelable(self.io);
                        defer self.raft_lock.unlock(self.io);
                        break :blk_ep self.meta.topology_epoch;
                    };
                    if (new_epoch != captured_topo_epoch) continue;
                    if (err == error.StaleSnapshot or err == error.SnapshotNotReady) {
                        switch (mode) {
                            .nrt => mode = .fresh,
                            .fresh => {},
                            .at_least => |seq| {
                                _ = try self.raft_host.clock.observe(seq);
                                mode = .fresh;
                            },
                        }
                        continue;
                    }
                }
                return err;
            },
            else => return err,
        }
    }
}

fn handleGetRoutes(self: *ClusterNode, out_env: *envs.Environment, call: *const native_session.RequestContext, limits: gw_output.Limits) !*gw_output.Encoded {
    if (call.input.len != 32) return error.InvalidInput;
    const CP = wire.iam.ClusterPerms;
    const can_view_all_routes = call.principal.allowsCluster(CP.cluster_monitor) or call.principal.allowsCluster(CP.schema_read);
    if (!can_view_all_routes and !call.principal.allowsAction(.read) and !call.principal.allowsAction(.write) and !call.principal.allowsAction(.admin)) {
        return error.Forbidden;
    }
    cluster_control.syncMetaFromLeader(self);
    var arena = std.heap.ArenaAllocator.init(self.allocator);
    defer arena.deinit();
    const aa = arena.allocator();

    const RouteRec = struct {
        placement: meta_state.ShardPlacement,
        entry: wire.routing.Projection.Entry,
    };
    var recs: std.ArrayList(RouteRec) = .empty;

    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        var pit = self.meta.placements.valueIterator();
        while (pit.next()) |p| {
            if (!can_view_all_routes and !call.principal.permits(p.kind)) continue;
            const kcopy = try aa.dupe(u8, p.kind);
            const vcopy = try aa.dupe(u64, p.voters);
            try recs.append(aa, .{
                .placement = .{
                    .shard_id = p.shard_id,
                    .kind = kcopy,
                    .range_first = p.range_first,
                    .range_last = p.range_last,
                    .voters = vcopy,
                    .epoch = p.epoch,
                },
                .entry = .{
                    .kind = kcopy,
                    .first = p.range_first,
                    .last = p.range_last,
                    .destination = null,
                },
            });
        }
    }

    // SDK `Projection.read` requires routes sorted ascending by `(kind, first)`.
    std.mem.sort(RouteRec, recs.items, {}, struct {
        fn less(_: void, x: RouteRec, y: RouteRec) bool {
            const ko = std.mem.order(u8, x.entry.kind, y.entry.kind);
            if (ko != .eq) return ko == .lt;
            if (x.entry.first != y.entry.first) return x.entry.first < y.entry.first;
            return x.placement.shard_id < y.placement.shard_id;
        }
    }.less);

    const entries = try aa.alloc(wire.routing.Projection.Entry, recs.items.len);
    var rev_hash = std.crypto.hash.sha2.Sha256.init(.{});
    rev_hash.update("burnish-routes-v1");
    for (recs.items, entries) |rec, *dst| {
        dst.* = rec.entry;
        meta_state.MetaState.updatePlacementDigest(&rev_hash, rec.placement);
    }
    return gw_output.Encoded.routesDirect(out_env, .{
        .revision = rev_hash.finalResult(),
        .routes = entries,
    }, limits);
}
