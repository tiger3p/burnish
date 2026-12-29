//! Operational, status, routes, admin control-plane, cluster metrics proxy, and
//! completion response encoder handlers for `burnish-http`.
//!
//! Strictly depends ONLY on `std`, `burnish_client`, and local `http_gateway` modules.
const std = @import("std");
const sdk = @import("sdk_client.zig").sdk;
const wire = sdk.protocol;
const json_out = @import("json_out.zig");
const sec = @import("security.zig");
const admin_mod = @import("admin.zig");
const http_parse = @import("http_parse.zig");
const server = @import("server.zig");

const Gateway = server.Gateway;
const HttpResponse = http_parse.HttpResponse;
const ParsedHeaders = http_parse.ParsedHeaders;

pub fn clientErrorStatus(err: anyerror) u16 {
    return switch (err) {
        error.OutOfMemory, error.ClientNotReady, error.ClientClosing => 503,
        error.ActiveCallLimit => 429,
        error.InputTooLarge, error.FrameTooLarge => 413,
        else => 400,
    };
}

pub fn jsonParseErrorResponse(self: *Gateway, err: anyerror) !HttpResponse {
    return switch (err) {
        error.OutOfMemory => self.makeJsonError(503, "out_of_memory", false, ""),
        error.DuplicateField => self.makeJsonError(400, "duplicate_field", false, ""),
        error.JsonTooDeep => self.makeJsonError(400, "json_too_deep", false, ""),
        else => self.makeJsonError(400, "invalid_json", false, ""),
    };
}

pub fn formatOutcomeHeaders(self: *Gateway, request_key: ?[]const u8, outcome_unknown: bool) !?[]u8 {
    if (request_key == null and !outcome_unknown) return null;
    var out: std.Io.Writer.Allocating = .init(self.allocator);
    errdefer out.deinit();
    if (request_key) |rk| {
        if (rk.len != 0 and http_parse.isAsciiToken(rk)) {
            try out.writer.print("X-Request-Key: {s}\r\n", .{rk});
        }
    }
    if (outcome_unknown) {
        try out.writer.writeAll("X-Outcome-Unknown: true\r\n");
    }
    if (out.written().len == 0) {
        out.deinit();
        return null;
    }
    return try out.toOwnedSlice();
}

pub fn makeOutcomeError(self: *Gateway, status: u16, code_name: []const u8, request_key: []const u8, outcome_unknown: bool) !HttpResponse {
    if (outcome_unknown) _ = self.outcome_unknown_total.fetchAdd(1, .monotonic);
    var out: std.Io.Writer.Allocating = .init(self.allocator);
    errdefer out.deinit();
    try out.writer.writeAll("{\"error\":");
    try json_out.writeJsonString(&out.writer, code_name);
    try out.writer.print(",\"outcome_unknown\":{s},\"request_key\":", .{if (outcome_unknown) "true" else "false"});
    try json_out.writeJsonString(&out.writer, request_key);
    try out.writer.writeAll("}\n");
    const extra = try formatOutcomeHeaders(self, request_key, outcome_unknown);
    errdefer if (extra) |eh| self.allocator.free(eh);
    return .{
        .status = status,
        .extra_headers_owned = extra,
        .body = try out.toOwnedSlice(),
        .compressible = false,
    };
}

fn finishOutcomeResponse(
    self: *Gateway,
    out: *std.Io.Writer.Allocating,
    status: u16,
    request_key: ?[]const u8,
    outcome_unknown: bool,
    is_head: bool,
) !HttpResponse {
    const extra = try formatOutcomeHeaders(self, request_key, outcome_unknown);
    errdefer if (extra) |eh| self.allocator.free(eh);
    return .{
        .status = status,
        .extra_headers_owned = extra,
        .body = try out.toOwnedSlice(),
        .is_head = is_head,
    };
}

/// Serialize `CreateApiKeyResult` (which contains a one-time plaintext API key
/// secret) into a single exact-sized heap buffer without `Allocating.toOwnedSlice()`
/// shrink-copy or growth reallocations leaving unzeroed secret copies on the heap.
pub fn encodeSensitiveApiKeyCreated(allocator: std.mem.Allocator, ck: wire.iam.CreateApiKeyResult) ![]u8 {
    var scratch: [64]u8 = undefined;
    defer std.crypto.secureZero(u8, &scratch);
    var counter: std.Io.Writer.Discarding = .init(&scratch);
    try json_out.writeCreateApiKeyResult(&counter.writer, ck);
    const exact_len = std.math.cast(usize, counter.fullCount()) orelse return error.OutOfMemory;
    const buf = try allocator.alloc(u8, exact_len);
    errdefer {
        std.crypto.secureZero(u8, buf);
        allocator.free(buf);
    }
    var fixed = std.Io.Writer.fixed(buf);
    try json_out.writeCreateApiKeyResult(&fixed, ck);
    std.debug.assert(fixed.end == buf.len);
    return buf;
}

pub fn encodeCompletion(
    self: *Gateway,
    comp: sdk.Completion,
    request_key: ?[]const u8,
    is_head: bool,
    domain_opt: ?[16]u8,
    uclient: *sdk.Client,
) !HttpResponse {
    return encodeCompletionWithPolicy(self, comp, request_key, is_head, domain_opt, false, uclient);
}

pub fn encodeCompletionWithPolicy(
    self: *Gateway,
    comp: sdk.Completion,
    request_key: ?[]const u8,
    is_head: bool,
    domain_opt: ?[16]u8,
    force_unknown_on_error: bool,
    uclient: *sdk.Client,
) !HttpResponse {
    var out: std.Io.Writer.Allocating = .init(self.allocator);
    errdefer out.deinit();
    switch (comp) {
        .transport => |fail| {
            const unknown = fail.outcome_unknown or force_unknown_on_error;
            if (unknown) _ = self.outcome_unknown_total.fetchAdd(1, .monotonic);
            try json_out.writeTransportError(&out.writer, fail.cause, unknown, request_key);
            const status: u16 = if (fail.cause == error.DeadlineExceeded) 504 else 502;
            return finishOutcomeResponse(self, &out, status, request_key, unknown, is_head);
        },
        .result => |res| {
            defer res.release();
            switch (res.value()) {
                .failure => |fail_in| {
                    var fail = fail_in;
                    if (force_unknown_on_error) fail.outcome_unknown = true;
                    if (fail.outcome_unknown) _ = self.outcome_unknown_total.fetchAdd(1, .monotonic);
                    try json_out.writeFailure(&out.writer, fail, request_key);
                    return finishOutcomeResponse(self, &out, json_out.httpStatusForCode(fail.code), request_key, fail.outcome_unknown, is_head);
                },
                .mutation => |mut| {
                    try json_out.writeMutationResult(&out.writer, mut, request_key orelse "");
                    return finishOutcomeResponse(self, &out, if (mut == .applied) 200 else 409, request_key, false, is_head);
                },
                .search => |sr| {
                    var est: usize = 256 + sr.hits.len * 128;
                    for (sr.hits) |h| {
                        if (h.source_json) |src| est += src.len + 16;
                    }
                    try out.ensureTotalCapacity(est);
                    try json_out.writeSearchResultValidated(&out.writer, sr);
                    return .{ .status = 200, .body = try out.toOwnedSlice(), .is_head = is_head };
                },
                .entity => |ent| {
                    try json_out.writeGetEntityResult(&out.writer, ent, null, null);
                    return .{ .status = if (ent.found) 200 else 404, .body = try out.toOwnedSlice(), .is_head = is_head };
                },
                .page_closed => {
                    try out.writer.writeAll("{\"closed\":true}\n");
                    return .{ .status = 200, .body = try out.toOwnedSlice(), .is_head = is_head };
                },
                .routes => |proj| {
                    try json_out.writeRoutesProjection(&out.writer, proj);
                    return .{ .status = 200, .body = try out.toOwnedSlice(), .is_head = is_head };
                },
                .ingest => |prog_in| {
                    var prog = prog_in;
                    if (request_key) |rk| {
                        if (json_out.decodeHexFixed(16, rk)) |user_id| {
                            prog.handle.id = user_id;
                        } else |_| {}
                    }
                    const dom: [16]u8 = domain_opt orelse (self.resolveDomainForClient(uclient) catch @as([16]u8, @splat(0)));
                    try json_out.writeIngestProgress(&out.writer, prog, dom);
                    return finishOutcomeResponse(self, &out, json_out.httpStatusForIngestDecision(prog.decision), request_key, false, is_head);
                },
                .schema => |sres| {
                    try json_out.writeSchemaResult(&out.writer, sres);
                    return finishOutcomeResponse(self, &out, json_out.httpStatusForSchemaDecision(sres.decision), request_key, false, is_head);
                },
                .layout => |lres| {
                    try json_out.writeLayoutResult(&out.writer, lres);
                    return finishOutcomeResponse(self, &out, json_out.httpStatusForLayoutDecision(lres.decision), request_key, false, is_head);
                },
                .membership => |mres| {
                    try json_out.writeMembershipResult(&out.writer, mres);
                    return finishOutcomeResponse(self, &out, json_out.httpStatusForMembershipDecision(mres.decision), request_key, false, is_head);
                },
                .owner => |ores| {
                    try json_out.writeOwnerResult(&out.writer, ores);
                    return finishOutcomeResponse(self, &out, json_out.httpStatusForOwnerDecision(ores.decision), request_key, false, is_head);
                },
                .backup => |bres| {
                    try json_out.writeBackupResult(&out.writer, bres);
                    return finishOutcomeResponse(self, &out, json_out.httpStatusForBackupDecision(bres.decision), request_key, false, is_head);
                },
                .verify_backup => |vres| {
                    try json_out.writeVerifyBackupResult(&out.writer, vres);
                    return .{ .status = if (vres.valid) 200 else 422, .body = try out.toOwnedSlice(), .is_head = is_head };
                },
                .restore => |rres| {
                    try json_out.writeRestoreResult(&out.writer, rres);
                    return finishOutcomeResponse(self, &out, json_out.httpStatusForBackupDecision(rres.decision), request_key, false, is_head);
                },
                .by_query => |bq_in| {
                    var bq = bq_in;
                    if (request_key) |rk| {
                        if (json_out.decodeHexFixed(16, rk)) |user_id| {
                            bq.id = user_id;
                        } else |_| {}
                    }
                    try json_out.writeByQueryResult(&out.writer, bq);
                    return finishOutcomeResponse(self, &out, json_out.httpStatusForByQueryResult(bq), request_key, false, is_head);
                },
                .rotate_key => |rk| {
                    try json_out.writeRotateKeyResult(&out.writer, rk);
                    return .{ .status = 200, .body = try out.toOwnedSlice(), .is_head = is_head };
                },
                .iam_auth => |ar| {
                    try json_out.writeIamAuthResult(&out.writer, ar);
                    return .{ .status = if (ar.authenticated) 200 else 401, .body = try out.toOwnedSlice(), .is_head = is_head, .compressible = false };
                },
                .iam_principal => |pi| {
                    try json_out.writePrincipalInfo(&out.writer, pi);
                    return .{ .status = 200, .body = try out.toOwnedSlice(), .is_head = is_head, .compressible = false };
                },
                .iam_roles => |rl| {
                    try json_out.writeRoleList(&out.writer, rl);
                    return .{ .status = 200, .body = try out.toOwnedSlice(), .is_head = is_head };
                },
                .iam_role => |rv| {
                    try json_out.writeRoleView(&out.writer, rv);
                    return .{ .status = 200, .body = try out.toOwnedSlice(), .is_head = is_head };
                },
                .iam_users => |ul| {
                    try json_out.writeUserList(&out.writer, ul);
                    return .{ .status = 200, .body = try out.toOwnedSlice(), .is_head = is_head };
                },
                .iam_user => |uv| {
                    try json_out.writeUserView(&out.writer, uv);
                    return .{ .status = 200, .body = try out.toOwnedSlice(), .is_head = is_head };
                },
                .iam_api_keys => |kl| {
                    try json_out.writeApiKeyList(&out.writer, kl);
                    return .{ .status = 200, .body = try out.toOwnedSlice(), .is_head = is_head };
                },
                .iam_api_key_created => |ck| {
                    const body = try encodeSensitiveApiKeyCreated(self.allocator, ck);
                    out.deinit();
                    return .{ .status = 201, .body = body, .sensitive_body = true, .is_head = is_head, .compressible = false };
                },
                .iam_deleted => |dr| {
                    try json_out.writeIamDeleteResult(&out.writer, dr);
                    return .{ .status = if (dr.deleted) 200 else 404, .body = try out.toOwnedSlice(), .is_head = is_head };
                },
                .admin_cluster => |ov| {
                    try json_out.writeClusterOverview(&out.writer, ov);
                    return .{ .status = 200, .body = try out.toOwnedSlice(), .is_head = is_head };
                },
                .admin_jobs => |jl| {
                    try json_out.writeJobList(&out.writer, jl);
                    return .{ .status = 200, .body = try out.toOwnedSlice(), .is_head = is_head };
                },
                .admin_backups => |bl| {
                    try json_out.writeBackupList(&out.writer, bl);
                    return .{ .status = 200, .body = try out.toOwnedSlice(), .is_head = is_head };
                },
                .admin_logs => |ll| {
                    try json_out.writeLogList(&out.writer, ll);
                    return .{ .status = 200, .body = try out.toOwnedSlice(), .is_head = is_head };
                },
                // Dedicated HTTP handlers decode these result variants directly; listing
                // them explicitly keeps the switch exhaustive so new SDK result variants
                // cannot silently fall into HTTP 500.
                .collection,
                .collections,
                .collection_get,
                .collection_update,
                .collection_drop,
                .analyze,
                .lookup,
                => return self.makeJsonError(500, "unexpected_result", is_head, ""),
            }
        },
    }
}

pub fn encodeSearchCompletionForPrincipal(
    self: *Gateway,
    comp: sdk.Completion,
    principal: sec.Principal,
) !HttpResponse {
    if (!principal.shared_upstream) {
        return encodeCompletion(self, comp, null, false, null, principal.upstream_client);
    }
    switch (comp) {
        .result => |res| {
            if (res.value() == .search) {
                defer res.release();
                var sr = res.value().search;
                var wrapped_cursor: ?[]u8 = null;
                defer if (wrapped_cursor) |wc| self.allocator.free(wc);
                if (sr.page) |pg| {
                    const wc = try self.tenant_guard.wrapCursor(self.allocator, principal.client_id, pg.cursor);
                    wrapped_cursor = wc;
                    sr.page = .{ .cursor = wc, .sequence = pg.sequence };
                }
                var out: std.Io.Writer.Allocating = .init(self.allocator);
                errdefer out.deinit();
                var est: usize = 256 + sr.hits.len * 128;
                for (sr.hits) |h| {
                    if (h.source_json) |src| est += src.len + 16;
                }
                try out.ensureTotalCapacity(est);
                try json_out.writeSearchResultValidated(&out.writer, sr);
                return .{ .status = 200, .body = try out.toOwnedSlice() };
            }
            return encodeCompletion(self, .{ .result = res }, null, false, null, principal.upstream_client);
        },
        .transport => return encodeCompletion(self, comp, null, false, null, principal.upstream_client),
    }
}

pub fn handleStatus(self: *Gateway, uclient: *sdk.Client, is_head: bool) !HttpResponse {
    const ready = self.checkUpstreamReady(uclient);
    const dom = uclient.domain() catch null;
    const stats = uclient.statistics() catch null;
    var out: std.Io.Writer.Allocating = .init(self.allocator);
    errdefer out.deinit();
    const w = &out.writer;
    try w.print("{{\"ready\":{s},\"call_capacity\":{d}", .{ if (ready) "true" else "false", uclient.callCapacity() });
    if (dom) |d| {
        try w.writeAll(",\"domain\":");
        try json_out.writeHexString(w, &d);
    }
    if (stats) |st| {
        try w.print(
            ",\"sdk\":{{\"sent_frames\":{d},\"received_frames\":{d},\"sent_bytes\":{d},\"received_bytes\":{d},\"heap_used_bytes\":{d},\"heap_limit_bytes\":{d}}}",
            .{ st.sent_frames, st.received_frames, st.sent_plaintext_bytes, st.received_plaintext_bytes, st.heap.used, st.heap.limit },
        );
    }
    try w.writeAll("}\n");
    return .{
        .status = if (ready) 200 else 503,
        .body = try out.toOwnedSlice(),
        .is_head = is_head,
    };
}

pub fn handleMetrics(self: *Gateway, principal: sec.Principal, is_head: bool) !HttpResponse {
    const ready = !self.stopping.load(.acquire) and principal.upstream_client.hasReadySession();
    const sdk_stats = principal.upstream_client.statistics() catch null;
    const prom = try json_out.renderAdapterPrometheus(self.allocator, .{
        .requests_total = self.requests_total.load(.monotonic),
        .reused_requests_total = self.reused_requests_total.load(.monotonic),
        .errors_total = self.errors_total.load(.monotonic),
        .rate_limited_total = self.rate_limited_total.load(.monotonic),
        .compressed_responses_total = self.compressed_responses_total.load(.monotonic),
        .access_log_dropped_total = self.access_log.droppedRecords(),
        .outcome_unknown_total = self.outcome_unknown_total.load(.monotonic),
        .mutate_requests = self.mutate_requests.load(.monotonic),
        .bulk_requests = self.bulk_requests.load(.monotonic),
        .search_requests = self.search_requests.load(.monotonic),
        .page_requests = self.page_requests.load(.monotonic),
        .status_requests = self.status_requests.load(.monotonic),
        .admin_requests = self.admin_requests.load(.monotonic),
        .active_connections = self.active_connections.load(.monotonic),
        .idle_keepalive_connections = self.idle_connections.load(.monotonic),
        .request_duration_hist = self.request_duration_hist.snapshot(),
        .ready = ready,
    }, sdk_stats);
    return .{
        .status = 200,
        .content_type = "text/plain; version=0.0.4; charset=utf-8",
        .body = prom,
        .is_head = is_head,
    };
}

pub fn handleRoutes(self: *Gateway, principal: sec.Principal, is_head: bool, obs: sdk.trace.Context) !HttpResponse {
    const uclient = principal.upstream_client;
    var req: ?*sdk.Request = sdk.Request.routes(uclient.environment(), null) catch |err| {
        return self.makeJsonError(clientErrorStatus(err), @errorName(err), is_head, "");
    };
    defer if (req) |r| r.release();
    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| {
        return self.makeJsonError(503, @errorName(err), is_head, "");
    };
    if (principal.kinds != null and comp == .result and comp.result.value() == .routes) {
        defer comp.result.release();
        const proj = comp.result.value().routes;
        const RouteItem = @typeInfo(@FieldType(wire.routing.Projection, "routes")).pointer.child;
        var filtered: std.ArrayList(RouteItem) = .empty;
        defer filtered.deinit(self.allocator);
        for (proj.routes) |entry| {
            if (principal.allows(.read, entry.kind) or principal.allows(.write, entry.kind) or principal.allows(.delete, entry.kind)) {
                try filtered.append(self.allocator, entry);
            }
        }
        var out: std.Io.Writer.Allocating = .init(self.allocator);
        errdefer out.deinit();
        try json_out.writeRoutesProjection(&out.writer, .{ .revision = proj.revision, .routes = filtered.items });
        return .{ .status = 200, .body = try out.toOwnedSlice(), .is_head = is_head };
    }
    return encodeCompletion(self, comp, null, is_head, null, uclient);
}

fn mapAdminBuildError(self: *Gateway, err: anyerror) !HttpResponse {
    return switch (err) {
        error.OutOfMemory => self.makeJsonError(503, "out_of_memory", false, ""),
        error.InputTooLarge => self.makeJsonError(413, "input_too_large", false, ""),
        error.DuplicateField => self.makeJsonError(400, "duplicate_field", false, ""),
        else => self.makeJsonError(400, @errorName(err), false, ""),
    };
}

pub fn handleAdmin(self: *Gateway, route: admin_mod.ParsedAdminRoute, ph: ParsedHeaders, body: []const u8, principal: sec.Principal, obs: sdk.trace.Context) !HttpResponse {
    const is_head = std.mem.eql(u8, ph.method, "HEAD");
    const is_delete = std.mem.eql(u8, ph.method, "DELETE");

    const uclient = principal.upstream_client;
    const domain = self.resolveDomainForClient(uclient) catch return self.makeJsonError(503, "client_not_ready", is_head, "");

    switch (route) {
        .begin => |res_kind| {
            if (ph.query.len != 0) return self.makeJsonError(400, "unexpected_query_param", false, "");
            const built = (switch (res_kind) {
                .schema => admin_mod.buildBeginSchema(self.allocator, self.io, uclient, domain, ph.idempotency_key, body),
                .layout => admin_mod.buildBeginLayout(self.allocator, self.io, uclient, domain, ph.idempotency_key, body),
                .membership => admin_mod.buildBeginMembership(self.allocator, self.io, uclient, domain, ph.idempotency_key, body),
                .owner => admin_mod.buildBeginOwner(self.allocator, self.io, uclient, domain, ph.idempotency_key, body),
                .backup => admin_mod.buildBeginBackup(self.allocator, self.io, uclient, domain, ph.idempotency_key, body),
                .restore => admin_mod.buildBeginRestore(self.allocator, self.io, uclient, domain, ph.idempotency_key, body),
            }) catch |err| return mapAdminBuildError(self, err);
            var req: ?*sdk.Request = built.request;
            defer if (req) |r| r.release();
            const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| {
                return makeOutcomeError(self, 503, @errorName(err), &built.id_hex, false);
            };
            return encodeCompletion(self, comp, &built.id_hex, false, domain, uclient);
        },
        .cancel_post => |res_kind| {
            if (ph.query.len != 0) return self.makeJsonError(400, "unexpected_query_param", false, "");
            const id = admin_mod.parseCancelBody(self.allocator, body, ph.idempotency_key) catch |err| return mapAdminBuildError(self, err);
            var id_hex: [32]u8 = undefined;
            _ = json_out.encodeHexBuf(&id_hex, &id);
            return executeAdminCancel(self, res_kind, id, &id_hex, domain, uclient, principal, obs);
        },
        .verify_backup => {
            if (ph.query.len != 0) return self.makeJsonError(400, "unexpected_query_param", false, "");
            var req: ?*sdk.Request = admin_mod.buildVerifyBackup(self.allocator, uclient, domain, body) catch |err| return mapAdminBuildError(self, err);
            defer if (req) |r| r.release();
            const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| {
                return self.makeJsonError(503, @errorName(err), false, "");
            };
            return encodeCompletion(self, comp, null, false, domain, uclient);
        },
        .rotate_encryption => {
            if (ph.query.len != 0) return self.makeJsonError(400, "unexpected_query_param", false, "");
            var req: ?*sdk.Request = admin_mod.buildRotateEncryptionKey(self.allocator, uclient, domain, body) catch |err| return mapAdminBuildError(self, err);
            defer if (req) |r| r.release();
            const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| {
                return self.makeJsonError(503, @errorName(err), false, "");
            };
            return encodeCompletion(self, comp, null, false, domain, uclient);
        },
        .by_id => |bid| {
            const id = json_out.decodeHexFixed(16, bid.id_hex) catch return self.makeJsonError(400, "invalid_task_id", is_head, "");
            if (is_delete) {
                if (ph.query.len != 0) return self.makeJsonError(400, "unexpected_query_param", false, "");
                return executeAdminCancel(self, bid.resource, id, bid.id_hex, domain, uclient, principal, obs);
            }
            const wait_terminal = admin_mod.parseAdminGetQuery(ph.query) catch return self.makeJsonError(400, "invalid_query_param", is_head, "");

            var req: ?*sdk.Request = (switch (bid.resource) {
                .schema => sdk.Request.schema(uclient.environment(), .get_schema, .{ .domain = domain, .id = id, .wait_terminal = wait_terminal }, uclient.defaultInputLimit()),
                .layout => sdk.Request.layout(uclient.environment(), .get_layout, .{ .domain = domain, .id = id, .wait_terminal = wait_terminal }, uclient.defaultInputLimit()),
                .membership => sdk.Request.membership(uclient.environment(), .get_membership, .{ .domain = domain, .id = id, .wait_terminal = wait_terminal }, uclient.defaultInputLimit()),
                .owner => sdk.Request.handoff(uclient.environment(), .get_owner, .{ .domain = domain, .id = id, .wait_terminal = wait_terminal }, uclient.defaultInputLimit()),
                .backup => sdk.Request.backup(uclient.environment(), .get_backup, .{ .domain = domain, .id = id, .wait_terminal = wait_terminal }, uclient.defaultInputLimit()),
                .restore => sdk.Request.restore(uclient.environment(), .get_restore, .{ .domain = domain, .id = id, .wait_terminal = wait_terminal }, uclient.defaultInputLimit()),
            }) catch |err| return self.makeJsonError(clientErrorStatus(err), @errorName(err), is_head, "");
            defer if (req) |r| r.release();

            const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| {
                return self.makeJsonError(503, @errorName(err), is_head, "");
            };
            return encodeCompletion(self, comp, bid.id_hex, is_head, domain, uclient);
        },
    }
}

fn executeAdminCancel(
    self: *Gateway,
    res_kind: admin_mod.Resource,
    id: [16]u8,
    id_hex: []const u8,
    domain: [16]u8,
    uclient: *sdk.Client,
    principal: sec.Principal,
    obs: sdk.trace.Context,
) !HttpResponse {
    var req: ?*sdk.Request = (switch (res_kind) {
        .schema => sdk.Request.schema(uclient.environment(), .cancel_schema, .{ .domain = domain, .id = id }, uclient.defaultInputLimit()),
        .layout => sdk.Request.layout(uclient.environment(), .cancel_layout, .{ .domain = domain, .id = id }, uclient.defaultInputLimit()),
        else => unreachable,
    }) catch |err| return self.makeJsonError(clientErrorStatus(err), @errorName(err), false, "");
    defer if (req) |r| r.release();
    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| {
        return makeOutcomeError(self, 503, @errorName(err), id_hex, false);
    };
    return encodeCompletion(self, comp, id_hex, false, domain, uclient);
}

fn resolveMetricsTarget(
    io: std.Io,
    opt_addr: ?std.Io.net.IpAddress,
    opt_host: ?server.ClusterMetricsHost,
) !std.Io.net.IpAddress {
    if (opt_addr) |addr| return addr;
    const host_port = opt_host orelse return error.NotConfigured;
    return sdk.resolveHost(io, host_port.host, host_port.port);
}

pub fn handleAdminClusterOverview(self: *Gateway, is_head: bool, principal: sec.Principal, obs: sdk.trace.Context) !HttpResponse {
    const uclient = principal.upstream_client;
    const domain = self.resolveDomainForClient(uclient) catch return self.makeJsonError(503, "client_not_ready", is_head, "");
    var req: ?*sdk.Request = sdk.Request.adminClusterOverview(uclient.environment(), .{ .domain = domain }, uclient.defaultInputLimit()) catch |err| {
        return self.makeJsonError(clientErrorStatus(err), @errorName(err), is_head, "");
    };
    defer if (req) |r| r.release();
    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| {
        return self.makeJsonError(503, @errorName(err), is_head, "");
    };
    return encodeCompletion(self, comp, null, is_head, domain, uclient);
}

pub fn handleAdminListJobs(self: *Gateway, is_head: bool, principal: sec.Principal, obs: sdk.trace.Context) !HttpResponse {
    const uclient = principal.upstream_client;
    const domain = self.resolveDomainForClient(uclient) catch return self.makeJsonError(503, "client_not_ready", is_head, "");
    var req: ?*sdk.Request = sdk.Request.adminListJobs(uclient.environment(), .{ .domain = domain }, uclient.defaultInputLimit()) catch |err| {
        return self.makeJsonError(clientErrorStatus(err), @errorName(err), is_head, "");
    };
    defer if (req) |r| r.release();
    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| {
        return self.makeJsonError(503, @errorName(err), is_head, "");
    };
    return encodeCompletion(self, comp, null, is_head, domain, uclient);
}

fn findQueryParamRaw(query: []const u8, name: []const u8) ?[]const u8 {
    if (query.len == 0) return null;
    var it = std.mem.splitScalar(u8, query, '&');
    while (it.next()) |pair| {
        if (pair.len == 0) continue;
        const eq = std.mem.indexOfScalar(u8, pair, '=') orelse continue;
        if (std.mem.eql(u8, pair[0..eq], name)) return pair[eq + 1 ..];
    }
    return null;
}

pub fn handleAdminListBackups(self: *Gateway, query: []const u8, is_head: bool, principal: sec.Principal, obs: sdk.trace.Context) !HttpResponse {
    const raw_repo = findQueryParamRaw(query, "repo") orelse {
        return self.makeJsonError(400, "missing_repo_param", is_head, "");
    };
    const repo_path = http_parse.percentDecode(self.allocator, raw_repo) catch {
        return self.makeJsonError(400, "invalid_repo_param", is_head, "");
    };
    defer self.allocator.free(repo_path);
    if (repo_path.len == 0 or repo_path.len > wire.admin_obs.max_repo_path_len or !std.unicode.utf8ValidateSlice(repo_path)) {
        return self.makeJsonError(400, "invalid_repo_param", is_head, "");
    }

    const uclient = principal.upstream_client;
    const domain = self.resolveDomainForClient(uclient) catch return self.makeJsonError(503, "client_not_ready", is_head, "");
    var req: ?*sdk.Request = sdk.Request.adminListBackups(
        uclient.environment(),
        .{ .domain = domain, .repo_path = repo_path },
        uclient.defaultInputLimit(),
    ) catch |err| {
        return self.makeJsonError(clientErrorStatus(err), @errorName(err), is_head, "");
    };
    defer if (req) |r| r.release();
    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| {
        return self.makeJsonError(503, @errorName(err), is_head, "");
    };
    return encodeCompletion(self, comp, null, is_head, domain, uclient);
}

pub fn handleAdminReadLogs(
    self: *Gateway,
    stream: wire.admin_obs.LogStream,
    query: []const u8,
    is_head: bool,
    principal: sec.Principal,
    obs: sdk.trace.Context,
) !HttpResponse {
    var limit: u32 = 100;
    if (findQueryParamRaw(query, "limit")) |raw_lim| {
        const parsed = json_out.parseStrictDecimal(u32, raw_lim) catch {
            return self.makeJsonError(400, "invalid_limit_param", is_head, "");
        };
        if (parsed == 0 or parsed > wire.admin_obs.max_log_entries) {
            return self.makeJsonError(400, "invalid_limit_param", is_head, "");
        }
        limit = parsed;
    }

    const uclient = principal.upstream_client;
    const domain = self.resolveDomainForClient(uclient) catch return self.makeJsonError(503, "client_not_ready", is_head, "");
    var req: ?*sdk.Request = sdk.Request.adminReadLogs(
        uclient.environment(),
        .{ .domain = domain, .stream = stream, .limit = limit },
        uclient.defaultInputLimit(),
    ) catch |err| {
        return self.makeJsonError(clientErrorStatus(err), @errorName(err), is_head, "");
    };
    defer if (req) |r| r.release();
    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| {
        return self.makeJsonError(503, @errorName(err), is_head, "");
    };
    return encodeCompletion(self, comp, null, is_head, domain, uclient);
}

pub fn handleClusterMetrics(self: *Gateway, is_head: bool) !HttpResponse {
    if (self.options.cluster_metrics_addr == null and self.options.cluster_metrics_host == null) {
        return self.makeJsonError(404, "cluster_metrics_not_configured", is_head, "");
    }
    const target = resolveMetricsTarget(
        self.io,
        self.options.cluster_metrics_addr,
        self.options.cluster_metrics_host,
    ) catch return self.makeJsonError(502, "cluster_metrics_unavailable", is_head, "");
    const timeout_ns = @min(self.options.io_timeout_ns, 3 * std.time.ns_per_s);
    const deadline_ns = std.Io.Clock.awake.now(self.io).nanoseconds + @as(i96, @intCast(timeout_ns));

    const fd = std.c.socket(if (target == .ip4) std.c.AF.INET else std.c.AF.INET6, std.c.SOCK.STREAM, std.c.IPPROTO.TCP);
    if (fd < 0) return self.makeJsonError(502, "cluster_metrics_unavailable", is_head, "");
    defer _ = std.c.close(fd);
    server.setNonblocking(fd) catch return self.makeJsonError(502, "cluster_metrics_unavailable", is_head, "");
    server.configureSocket(fd);

    const Sockaddr = union { ip4: std.c.sockaddr.in, ip6: std.c.sockaddr.in6 };
    var saddr: Sockaddr = switch (target) {
        .ip4 => |a4| .{ .ip4 = .{ .port = std.mem.nativeToBig(u16, a4.port), .addr = @bitCast(a4.bytes) } },
        .ip6 => |a6| .{ .ip6 = .{ .port = std.mem.nativeToBig(u16, a6.port), .addr = a6.bytes, .flowinfo = a6.flow, .scope_id = a6.interface.index } },
    };
    const slen: std.c.socklen_t = if (target == .ip4) @sizeOf(std.c.sockaddr.in) else @sizeOf(std.c.sockaddr.in6);
    if (std.c.connect(fd, @ptrCast(&saddr), slen) < 0) {
        switch (std.posix.errno(-1)) {
            .INPROGRESS, .INTR, .ALREADY => {
                while (!self.stopping.load(.acquire)) {
                    const now = std.Io.Clock.awake.now(self.io).nanoseconds;
                    if (now >= deadline_ns) return self.makeJsonError(504, "cluster_metrics_timeout", is_head, "");
                    const rem_ms: c_int = @intCast(@min(@divTrunc(deadline_ns - now + std.time.ns_per_ms - 1, std.time.ns_per_ms), 50));
                    var pfd = [1]std.posix.pollfd{.{ .fd = fd, .events = std.posix.POLL.OUT, .revents = 0 }};
                    const rc = std.c.poll(&pfd, 1, rem_ms);
                    if (rc < 0 and std.posix.errno(rc) == .INTR) continue;
                    if (rc < 0) return self.makeJsonError(502, "cluster_metrics_unavailable", is_head, "");
                    if (rc > 0) break;
                }
                if (self.stopping.load(.acquire)) return self.makeJsonError(503, "gateway_stopping", is_head, "");
                var so_err: c_int = 0;
                var so_len: std.c.socklen_t = @sizeOf(c_int);
                if (std.c.getsockopt(fd, std.c.SOL.SOCKET, std.c.SO.ERROR, &so_err, &so_len) < 0 or so_err != 0) {
                    return self.makeJsonError(502, "cluster_metrics_unavailable", is_head, "");
                }
            },
            else => return self.makeJsonError(502, "cluster_metrics_unavailable", is_head, ""),
        }
    }

    const req_bytes = "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    if (!self.rawWriteAllWithDeadline(fd, req_bytes, deadline_ns)) {
        if (self.stopping.load(.acquire)) return self.makeJsonError(503, "gateway_stopping", is_head, "");
        return self.makeJsonError(502, "cluster_metrics_unavailable", is_head, "");
    }

    var raw: std.ArrayList(u8) = .empty;
    defer raw.deinit(self.allocator);
    var buf: [8192]u8 = undefined;
    while (true) {
        const n = self.rawReadWithDeadline(fd, &buf, deadline_ns) catch |err| switch (err) {
            error.Stopping => return self.makeJsonError(503, "gateway_stopping", is_head, ""),
            error.Timeout => return self.makeJsonError(504, "cluster_metrics_timeout", is_head, ""),
            else => return self.makeJsonError(502, "cluster_metrics_unavailable", is_head, ""),
        };
        if (n == 0) break;
        if (raw.items.len + n > server.max_cluster_metrics_bytes) {
            return self.makeJsonError(502, "cluster_metrics_too_large", is_head, "");
        }
        try raw.appendSlice(self.allocator, buf[0..n]);
    }

    const body_slice = http_parse.parseClusterMetricsResponse(raw.items) catch |err| switch (err) {
        error.UpstreamError => return self.makeJsonError(502, "cluster_metrics_upstream_error", is_head, ""),
        error.Truncated => return self.makeJsonError(502, "cluster_metrics_truncated", is_head, ""),
        error.InvalidResponse => return self.makeJsonError(502, "cluster_metrics_invalid_response", is_head, ""),
    };
    const out_body = try self.allocator.dupe(u8, body_slice);
    return .{
        .status = 200,
        .content_type = "text/plain; version=0.0.4; charset=utf-8",
        .extra_headers = "X-Content-Type-Options: nosniff\r\n",
        .body = out_body,
        .is_head = is_head,
    };
}

test "resolveMetricsTarget supports IP literals and DNS hostnames" {
    const io = std.testing.io;
    try std.testing.expectError(error.NotConfigured, resolveMetricsTarget(io, null, null));

    const ip_direct = try std.Io.net.IpAddress.parse("127.0.0.1", 9100);
    const resolved_ip = try resolveMetricsTarget(io, ip_direct, null);
    try std.testing.expectEqual(@as(u16, 9100), resolved_ip.getPort());

    const resolved_dns = try resolveMetricsTarget(io, null, .{ .host = "localhost", .port = 9100 });
    try std.testing.expectEqual(@as(u16, 9100), resolved_dns.getPort());
}

test "clientErrorStatus maps transport/capacity/size errors to proper HTTP statuses" {
    try std.testing.expectEqual(@as(u16, 503), clientErrorStatus(error.OutOfMemory));
    try std.testing.expectEqual(@as(u16, 503), clientErrorStatus(error.ClientNotReady));
    try std.testing.expectEqual(@as(u16, 503), clientErrorStatus(error.ClientClosing));
    try std.testing.expectEqual(@as(u16, 429), clientErrorStatus(error.ActiveCallLimit));
    try std.testing.expectEqual(@as(u16, 413), clientErrorStatus(error.InputTooLarge));
    try std.testing.expectEqual(@as(u16, 413), clientErrorStatus(error.FrameTooLarge));
    try std.testing.expectEqual(@as(u16, 400), clientErrorStatus(error.InvalidInput));
}

test "encodeSensitiveApiKeyCreated + HttpResponse.deinit scrubs all secret bytes before free" {
    const sentinel = "brn_SUPER_SECRET_HTTP_KEY_998877665544";
    const AuditAlloc = struct {
        inner: std.mem.Allocator,
        leaked_secret: bool = false,
        freed_count: usize = 0,
        fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return self.inner.rawAlloc(len, alignment, ra);
        }
        fn resize(ctx: *anyopaque, buf: []u8, alignment: std.mem.Alignment, new_len: usize, ra: usize) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return self.inner.rawResize(buf, alignment, new_len, ra);
        }
        fn remap(ctx: *anyopaque, buf: []u8, alignment: std.mem.Alignment, new_len: usize, ra: usize) ?[*]u8 {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return self.inner.rawRemap(buf, alignment, new_len, ra);
        }
        fn free(ctx: *anyopaque, buf: []u8, alignment: std.mem.Alignment, ra: usize) void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.freed_count += 1;
            if (std.mem.indexOf(u8, buf, sentinel) != null) self.leaked_secret = true;
            self.inner.rawFree(buf, alignment, ra);
        }
        fn allocator(self: *@This()) std.mem.Allocator {
            return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
        }
    };
    var audit = AuditAlloc{ .inner = std.testing.allocator };
    const body = try encodeSensitiveApiKeyCreated(audit.allocator(), .{
        .api_key = .{ .id = "key-1", .name = "ci", .owner = "user:alice" },
        .secret = sentinel,
    });
    try std.testing.expect(std.mem.indexOf(u8, body, sentinel) != null);
    const resp = HttpResponse{ .status = 201, .body = body, .sensitive_body = true, .compressible = false };
    resp.deinit(audit.allocator());
    try std.testing.expectEqual(@as(usize, 1), audit.freed_count);
    try std.testing.expect(!audit.leaked_secret);
}
