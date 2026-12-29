//! Data-plane HTTP handlers (entity GET/mutation, search, paging, bulk, ingest,
//! and by-query lifecycle) for `burnish-http` (`ZS-315`).
//!
//! Strictly depends ONLY on `std`, `burnish_client`, and local `http_gateway` modules.
const std = @import("std");
const A = std.mem.Allocator;
const sdk = @import("sdk_client.zig").sdk;
const wire = sdk.protocol;
const dsl = sdk.dsl;
const json_out = @import("json_out.zig");
const sec = @import("security.zig");
const admin_mod = @import("admin.zig");
const http_parse = @import("http_parse.zig");
const handlers_ops = @import("handlers_ops.zig");
const server = @import("server.zig");

const Gateway = server.Gateway;
const HttpResponse = http_parse.HttpResponse;
const ParsedHeaders = http_parse.ParsedHeaders;

pub fn handleEntityGet(
    self: *Gateway,
    kind: []const u8,
    raw_key: []const u8,
    query: []const u8,
    is_head: bool,
    principal: sec.Principal,
    obs: sdk.trace.Context,
) !HttpResponse {
    const key = http_parse.percentDecode(self.allocator, raw_key) catch return self.makeJsonError(400, "invalid_entity_key", is_head, "");
    defer self.allocator.free(key);
    if (!std.unicode.utf8ValidateSlice(key)) return self.makeJsonError(400, "invalid_entity_key", is_head, "");

    const uclient = principal.upstream_client;
    var q_arena = std.heap.ArenaAllocator.init(self.allocator);
    defer q_arena.deinit();
    const default_dom = self.resolveDomainForClient(uclient) catch null;
    const parsed_q = http_parse.parseEntityGetQuery(q_arena.allocator(), query, default_dom) catch |err| {
        if (err == error.ClientNotReady) return self.makeJsonError(503, "client_not_ready", is_head, "");
        return self.makeJsonError(400, "invalid_query_param", is_head, "");
    };

    var req: ?*sdk.Request = sdk.Request.getEntity(
        uclient.environment(),
        .{
            .key = .{ .kind = kind, .key = key },
            .mode = parsed_q.mode,
            .source = parsed_q.source,
        },
        uclient.defaultInputLimit(),
    ) catch |err| {
        return self.makeJsonError(handlers_ops.clientErrorStatus(err), @errorName(err), is_head, "");
    };
    defer if (req) |r| r.release();

    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| {
        return self.makeJsonError(503, @errorName(err), is_head, "");
    };
    switch (comp) {
        .result => |res| {
            if (res.value() == .entity) {
                defer res.release();
                const ent = res.value().entity;
                var out: std.Io.Writer.Allocating = .init(self.allocator);
                errdefer out.deinit();
                try json_out.writeGetEntityResult(&out.writer, ent, kind, key);
                return .{
                    .status = if (ent.found) 200 else 404,
                    .body = try out.toOwnedSlice(),
                    .is_head = is_head,
                };
            }
            return handlers_ops.encodeCompletion(self, .{ .result = res }, null, is_head, null, uclient);
        },
        .transport => return handlers_ops.encodeCompletion(self, comp, null, is_head, null, uclient),
    }
}

pub fn handleEntityMutation(
    self: *Gateway,
    op: wire.types.Operation,
    kind: []const u8,
    raw_key: []const u8,
    ph: ParsedHeaders,
    body: []const u8,
    principal: sec.Principal,
    obs: sdk.trace.Context,
) !HttpResponse {
    const key = http_parse.percentDecode(self.allocator, raw_key) catch return self.makeJsonError(400, "invalid_entity_key", false, "");
    defer self.allocator.free(key);
    if (!std.unicode.utf8ValidateSlice(key)) return self.makeJsonError(400, "invalid_entity_key", false, "");

    const uclient = principal.upstream_client;
    const domain = self.resolveDomainForClient(uclient) catch return self.makeJsonError(503, "client_not_ready", false, "");

    var gen_key_buf: [32]u8 = undefined;
    const req_key: []const u8 = if (ph.idempotency_key) |ik| ik else blk: {
        var rand_bytes: [16]u8 = undefined;
        self.io.randomSecure(&rand_bytes) catch return self.makeJsonError(500, "rng_failed", false, "");
        break :blk json_out.encodeHexBuf(&gen_key_buf, &rand_bytes);
    };

    var scoped_key_owned: ?[]u8 = null;
    defer if (scoped_key_owned) |sk| self.allocator.free(sk);
    const wire_req_key: []const u8 = if (principal.shared_upstream) blk_s: {
        // Length-prefix `client_id` so two distinct `(client_id, req_key)` pairs can never collide.
        const sk = try std.fmt.allocPrint(self.allocator, "{d}:{s}:{s}", .{ principal.client_id.len, principal.client_id, req_key });
        scoped_key_owned = sk;
        break :blk_s sk;
    } else req_key;

    var mb = switch (op) {
        .put => sdk.MutationBuilder.put(domain, kind, key, wire_req_key),
        .patch => sdk.MutationBuilder.patch(domain, kind, key, wire_req_key),
        .delete => sdk.MutationBuilder.delete(domain, kind, key, wire_req_key),
    };

    var explicit_existence: ?wire.types.Existence = null;
    if (ph.existence) |ex| {
        if (std.mem.eql(u8, ex, "any")) {
            explicit_existence = .any;
        } else if (std.mem.eql(u8, ex, "missing")) {
            explicit_existence = .missing;
        } else if (std.mem.eql(u8, ex, "present")) {
            explicit_existence = .present;
        } else return self.makeJsonError(400, "invalid_existence_header", false, "");
        mb = mb.withExistence(explicit_existence.?);
    }
    if (ph.if_match != null and ph.if_none_match != null) {
        return self.makeJsonError(400, "conflicting_conditional_headers", false, "");
    }
    if (ph.if_none_match) |inm| {
        if (!std.mem.eql(u8, inm, "*")) return self.makeJsonError(400, "invalid_if_none_match", false, "");
        if (explicit_existence) |ee| if (ee != .missing) return self.makeJsonError(400, "conflicting_conditional_headers", false, "");
        mb = mb.withExistence(.missing);
    }
    var if_match_rev: ?[32]u8 = null;
    if (ph.if_match) |im| {
        if (std.mem.eql(u8, im, "*")) {
            if (explicit_existence) |ee| if (ee != .present) return self.makeJsonError(400, "conflicting_conditional_headers", false, "");
            mb = mb.withExistence(.present);
        } else {
            const unquoted = if (im.len >= 2 and im[0] == '"' and im[im.len - 1] == '"')
                im[1 .. im.len - 1]
            else if (std.mem.indexOfScalar(u8, im, '"') != null)
                return self.makeJsonError(400, "invalid_if_match", false, "")
            else
                im;
            const rev = json_out.decodeHexFixed(32, unquoted) catch return self.makeJsonError(400, "invalid_if_match", false, "");
            if_match_rev = rev;
            mb = mb.withRevision(rev);
        }
    }
    if (ph.revision) |rv| {
        const rev = json_out.decodeHexFixed(32, rv) catch return self.makeJsonError(400, "invalid_revision_header", false, "");
        if (if_match_rev) |imr| if (!std.mem.eql(u8, &imr, &rev)) return self.makeJsonError(400, "conflicting_conditional_headers", false, "");
        mb = mb.withRevision(rev);
    }
    if (ph.incarnation) |iv| {
        const inc = json_out.decodeHexFixed(32, iv) catch return self.makeJsonError(400, "invalid_incarnation_header", false, "");
        mb = mb.withIncarnation(inc);
    }
    if (ph.schema_constraint) |sv| {
        const sc = json_out.decodeHexFixed(32, sv) catch return self.makeJsonError(400, "invalid_schema_constraint", false, "");
        mb = mb.withSchemaConstraint(sc);
    }

    const json_body: ?[]const u8 = if (op == .delete) blk: {
        if (body.len != 0) return self.makeJsonError(400, "delete_must_not_have_body", false, "");
        break :blk null;
    } else blk: {
        if (body.len == 0) return self.makeJsonError(400, "missing_body", false, "");
        break :blk body;
    };

    var req: ?*sdk.Request = mb.buildJsonForClient(uclient, json_body) catch |err| {
        return self.makeJsonError(handlers_ops.clientErrorStatus(err), @errorName(err), false, "");
    };
    defer if (req) |r| r.release();

    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| {
        return handlers_ops.makeOutcomeError(self, 503, @errorName(err), req_key, false);
    };
    return handlers_ops.encodeCompletion(self, comp, req_key, false, domain, uclient);
}

fn makeDslError(self: *Gateway, err: anyerror, diag: *const dsl.Diagnostic) !HttpResponse {
    const status = handlers_ops.clientErrorStatus(err);
    if (!diag.has_error) {
        return self.makeJsonError(status, @errorName(err), false, "");
    }
    var out: std.Io.Writer.Allocating = .init(self.allocator);
    errdefer out.deinit();
    try out.writer.writeAll("{\"error\":");
    try json_out.writeJsonString(&out.writer, @errorName(err));
    try out.writer.writeAll(",\"path\":");
    try json_out.writeJsonString(&out.writer, diag.path());
    try out.writer.writeAll(",\"detail\":");
    try json_out.writeJsonString(&out.writer, diag.message());
    try out.writer.writeAll("}\n");
    return .{
        .status = status,
        .body = try out.toOwnedSlice(),
        .compressible = false,
    };
}

fn principalAllowsRelationStages(principal: sec.Principal, stages: []const sdk.protocol.types.search_relations.Stage) bool {
    for (stages) |st| {
        if (st.target_kind.len != 0) {
            if (!principal.allows(.read, st.target_kind)) return false;
        } else if (st.target_kinds.len != 0) {
            for (st.target_kinds) |tk| {
                if (!principal.allows(.read, tk)) return false;
            }
        } else if (principal.kinds != null) {
            // Restricted gateway principal sharing a broad upstream client MUST name explicit permitted targets.
            return false;
        }
    }
    return true;
}

fn principalAllowsIncludeSpecs(principal: sec.Principal, specs: []const sdk.protocol.types.search_include.Spec) bool {
    for (specs) |spec| {
        if (spec.targets.len == 0) {
            if (principal.kinds != null) return false;
        } else {
            for (spec.targets) |tk| {
                if (!principal.allows(.read, tk)) return false;
            }
        }
        if (spec.children.len != 0 and !principalAllowsIncludeSpecs(principal, spec.children)) return false;
    }
    return true;
}

pub fn handleSearch(self: *Gateway, body: []const u8, principal: sec.Principal, obs: sdk.trace.Context) !HttpResponse {
    const uclient = principal.upstream_client;
    const effective = if (body.len == 0) "{}" else body;
    var diag: dsl.Diagnostic = .{};
    var sb = dsl.parseSearchRequestWithDiag(self.allocator, effective, &diag) catch |err| {
        return makeDslError(self, err, &diag);
    };
    defer sb.deinit();

    if (principal.kinds) |allowed_kinds| {
        const preview = sb.build() catch |err| {
            return self.makeJsonError(handlers_ops.clientErrorStatus(err), @errorName(err), false, "");
        };
        if (preview.kinds) |ks| {
            for (ks) |k| {
                if (!principal.allows(.read, k)) return self.makeJsonError(403, "forbidden", false, "");
            }
        } else {
            // Scope wildcard search strictly to this principal's permitted kinds.
            if (allowed_kinds.len == 0) return self.makeJsonError(403, "forbidden", false, "");
            try sb.setKinds(allowed_kinds);
        }
        if (!principalAllowsRelationStages(principal, preview.relations.stages)) {
            return self.makeJsonError(403, "forbidden", false, "");
        }
        if (!principalAllowsIncludeSpecs(principal, preview.include)) {
            return self.makeJsonError(403, "forbidden", false, "");
        }
    }

    var req: ?*sdk.Request = sb.buildForClient(uclient) catch |err| {
        return self.makeJsonError(handlers_ops.clientErrorStatus(err), @errorName(err), false, "");
    };
    defer if (req) |r| r.release();

    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| {
        return self.makeJsonError(503, @errorName(err), false, "");
    };
    return handlers_ops.encodeSearchCompletionForPrincipal(self, comp, principal);
}

pub fn handlePageNext(self: *Gateway, body: []const u8, principal: sec.Principal, obs: sdk.trace.Context) !HttpResponse {
    const uclient = principal.upstream_client;
    var parse_arena = std.heap.ArenaAllocator.init(self.allocator);
    defer parse_arena.deinit();
    const parsed_val = json_out.parseStrictValueBorrowed(parse_arena.allocator(), body) catch |err| {
        return handlers_ops.jsonParseErrorResponse(self, err);
    };
    if (parsed_val != .object) return self.makeJsonError(400, "invalid_json", false, "");
    const o = parsed_val.object;
    json_out.checkAllowedKeys(o, &.{ "cursor", "sequence", "size" }) catch return self.makeJsonError(400, "unknown_field", false, "");
    const cursor_hex = if (o.get("cursor")) |v| (if (v == .string) v.string else return self.makeJsonError(400, "invalid_cursor", false, "")) else return self.makeJsonError(400, "missing_cursor", false, "");
    const seq_v = o.get("sequence") orelse return self.makeJsonError(400, "missing_sequence", false, "");
    const size_v = o.get("size") orelse return self.makeJsonError(400, "missing_size", false, "");
    const seq = json_out.jsonToUnsigned(u64, seq_v) catch return self.makeJsonError(400, "invalid_sequence", false, "");
    const size = json_out.jsonToUnsigned(u64, size_v) catch return self.makeJsonError(400, "invalid_size", false, "");
    const cursor_bytes = json_out.decodeHexAlloc(self.allocator, cursor_hex) catch return self.makeJsonError(400, "invalid_cursor_hex", false, "");
    defer self.allocator.free(cursor_bytes);

    const raw_cursor: []const u8 = if (principal.shared_upstream)
        self.tenant_guard.unwrapCursor(principal.client_id, cursor_bytes) orelse return self.makeJsonError(403, "forbidden", false, "")
    else
        cursor_bytes;

    var req: ?*sdk.Request = sdk.Request.nextPage(uclient.environment(), .{
        .cursor = raw_cursor,
        .sequence = seq,
        .size = size,
    }) catch |err| return self.makeJsonError(handlers_ops.clientErrorStatus(err), @errorName(err), false, "");
    defer if (req) |r| r.release();

    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| {
        return self.makeJsonError(503, @errorName(err), false, "");
    };
    return handlers_ops.encodeSearchCompletionForPrincipal(self, comp, principal);
}

pub fn handlePageClose(self: *Gateway, body: []const u8, principal: sec.Principal, obs: sdk.trace.Context) !HttpResponse {
    const uclient = principal.upstream_client;
    var parse_arena = std.heap.ArenaAllocator.init(self.allocator);
    defer parse_arena.deinit();
    const parsed_val = json_out.parseStrictValueBorrowed(parse_arena.allocator(), body) catch |err| {
        return handlers_ops.jsonParseErrorResponse(self, err);
    };
    if (parsed_val != .object) return self.makeJsonError(400, "invalid_json", false, "");
    const o = parsed_val.object;
    json_out.checkAllowedKeys(o, &.{"cursor"}) catch return self.makeJsonError(400, "unknown_field", false, "");
    const cursor_hex = if (o.get("cursor")) |v| (if (v == .string) v.string else return self.makeJsonError(400, "invalid_cursor", false, "")) else return self.makeJsonError(400, "missing_cursor", false, "");
    const cursor_bytes = json_out.decodeHexAlloc(self.allocator, cursor_hex) catch return self.makeJsonError(400, "invalid_cursor_hex", false, "");
    defer self.allocator.free(cursor_bytes);

    const raw_cursor: []const u8 = if (principal.shared_upstream)
        self.tenant_guard.unwrapCursor(principal.client_id, cursor_bytes) orelse return self.makeJsonError(403, "forbidden", false, "")
    else
        cursor_bytes;

    var req: ?*sdk.Request = sdk.Request.closePage(uclient.environment(), raw_cursor) catch |err| {
        return self.makeJsonError(handlers_ops.clientErrorStatus(err), @errorName(err), false, "");
    };
    defer if (req) |r| r.release();

    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| {
        return self.makeJsonError(503, @errorName(err), false, "");
    };
    return handlers_ops.encodeCompletion(self, comp, null, false, null, uclient);
}

fn effectiveScopedId(principal: sec.Principal, user_id: [16]u8) [16]u8 {
    // Only shared-upstream static tokens need gateway-side ID namespacing; IAM-delegated
    // principals carry `Open.act_as` so `ClusterNode` already isolates ownership by true
    // principal and admin job listings return unhashed cluster-side IDs (`ZS-376`).
    return if (principal.shared_upstream and !principal.iam_delegated)
        sec.TenantGuard.scopeIngestId(principal.client_id, user_id)
    else
        user_id;
}

pub fn handleBeginByQuery(
    self: *Gateway,
    is_update: bool,
    ph: ParsedHeaders,
    body: []const u8,
    principal: sec.Principal,
    obs: sdk.trace.Context,
) !HttpResponse {
    const uclient = principal.upstream_client;
    const domain = self.resolveDomainForClient(uclient) catch return self.makeJsonError(503, "client_not_ready", false, "");
    const effective_body = if (body.len == 0) "{}" else body;

    var parse_arena = std.heap.ArenaAllocator.init(self.allocator);
    defer parse_arena.deinit();
    const id_parsed = json_out.parseStrictValueBorrowed(parse_arena.allocator(), effective_body) catch |err| {
        return handlers_ops.jsonParseErrorResponse(self, err);
    };
    if (id_parsed != .object) return self.makeJsonError(400, "invalid_json", false, "");
    const resolved_id = admin_mod.resolveTaskId(self.io, id_parsed.object.get("id"), ph.idempotency_key) catch |err| return switch (err) {
        error.RngFailed => self.makeJsonError(500, "rng_failed", false, ""),
        error.ConflictingTaskId => self.makeJsonError(400, "conflicting_request_key", false, ""),
        else => self.makeJsonError(400, "invalid_task_id", false, ""),
    };
    const user_id = resolved_id.id;
    const wire_id = effectiveScopedId(principal, user_id);
    var id_hex_buf: [32]u8 = undefined;
    const id_hex = json_out.encodeHexBuf(&id_hex_buf, &user_id);

    var diag: dsl.Diagnostic = .{};
    const vlimits_opt: ?wire.values.Limits = if (is_update) uclient.defaultValueLimits() else null;
    var parsed = dsl.parseByQueryValueWithDiag(self.allocator, domain, wire_id, is_update, id_parsed, vlimits_opt, &diag) catch |err| {
        return makeDslError(self, err, &diag);
    };
    defer parsed.deinit();

    if (ph.query.len != 0) {
        const q_wait = admin_mod.parseAdminGetQuery(ph.query) catch return self.makeJsonError(400, "invalid_query_param", false, "");
        if (id_parsed.object.get("wait_terminal") == null or q_wait) {
            parsed.input.wait_terminal = q_wait;
        }
    }

    if (principal.kinds) |allowed_kinds| {
        const mut_act: sec.Action = if (is_update) .write else .delete;
        if (parsed.input.kinds) |ks| {
            for (ks) |k| {
                if (!principal.allows(.read, k) or !principal.allows(mut_act, k)) {
                    return self.makeJsonError(403, "forbidden", false, "");
                }
            }
        } else {
            if (allowed_kinds.len == 0) return self.makeJsonError(403, "forbidden", false, "");
            parsed.input.kinds = allowed_kinds;
        }
        if (!principalAllowsRelationStages(principal, parsed.input.relations.stages)) {
            return self.makeJsonError(403, "forbidden", false, "");
        }
    }

    const method: wire.types.Method = if (is_update) .begin_update_by_query else .begin_delete_by_query;
    var req: ?*sdk.Request = sdk.Request.byQuery(uclient.environment(), method, parsed.input, uclient.defaultInputLimit()) catch |err| {
        return self.makeJsonError(handlers_ops.clientErrorStatus(err), @errorName(err), false, "");
    };
    defer if (req) |r| r.release();

    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| {
        return handlers_ops.makeOutcomeError(self, 503, @errorName(err), id_hex, false);
    };
    return handlers_ops.encodeCompletion(self, comp, id_hex, false, domain, uclient);
}

pub fn handleByQueryGet(
    self: *Gateway,
    id_hex: []const u8,
    query: []const u8,
    is_head: bool,
    principal: sec.Principal,
    obs: sdk.trace.Context,
) !HttpResponse {
    const user_id = json_out.decodeHexFixed(16, id_hex) catch return self.makeJsonError(400, "invalid_task_id", is_head, "");
    const wait_terminal = admin_mod.parseAdminGetQuery(query) catch return self.makeJsonError(400, "invalid_query_param", is_head, "");
    const uclient = principal.upstream_client;
    const domain = self.resolveDomainForClient(uclient) catch return self.makeJsonError(503, "client_not_ready", is_head, "");
    const wire_id = effectiveScopedId(principal, user_id);

    var req: ?*sdk.Request = sdk.Request.byQuery(
        uclient.environment(),
        .get_by_query,
        .{ .domain = domain, .id = wire_id, .wait_terminal = wait_terminal },
        uclient.defaultInputLimit(),
    ) catch |err| return self.makeJsonError(handlers_ops.clientErrorStatus(err), @errorName(err), is_head, "");
    defer if (req) |r| r.release();

    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| {
        return self.makeJsonError(503, @errorName(err), is_head, "");
    };
    return handlers_ops.encodeCompletion(self, comp, id_hex, is_head, domain, uclient);
}

pub fn handleByQueryCancel(
    self: *Gateway,
    id_hex: []const u8,
    principal: sec.Principal,
    obs: sdk.trace.Context,
) !HttpResponse {
    const user_id = json_out.decodeHexFixed(16, id_hex) catch return self.makeJsonError(400, "invalid_task_id", false, "");
    const uclient = principal.upstream_client;
    const domain = self.resolveDomainForClient(uclient) catch return self.makeJsonError(503, "client_not_ready", false, "");
    const wire_id = effectiveScopedId(principal, user_id);

    var req: ?*sdk.Request = sdk.Request.byQuery(
        uclient.environment(),
        .cancel_by_query,
        .{ .domain = domain, .id = wire_id },
        uclient.defaultInputLimit(),
    ) catch |err| return self.makeJsonError(handlers_ops.clientErrorStatus(err), @errorName(err), false, "");
    defer if (req) |r| r.release();

    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| {
        return handlers_ops.makeOutcomeError(self, 503, @errorName(err), id_hex, false);
    };
    return handlers_ops.encodeCompletion(self, comp, id_hex, false, domain, uclient);
}

fn cancelIngestConfirmed(uclient: *sdk.Client, handle: wire.ingestion.Handle, principal: sec.Principal, obs: sdk.trace.Context) bool {
    var req: ?*sdk.Request = sdk.Request.ingest(
        uclient.environment(),
        .{ .cancel = handle },
        uclient.defaultInputLimit(),
    ) catch return false;
    defer if (req) |r| r.release();
    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch return false;
    return switch (comp) {
        .transport => false,
        .result => |res| blk: {
            defer res.release();
            break :blk switch (res.value()) {
                .ingest => |prog| prog.decision == .accepted or prog.phase == .cancelled,
                else => false,
            };
        },
    };
}

fn callBulkStep(
    self: *Gateway,
    uclient: *sdk.Client,
    req_ptr: *?*sdk.Request,
    id_hex: []const u8,
    domain: [16]u8,
    explicit_id: bool,
    handle_opt: ?wire.ingestion.Handle,
    wrote_durable: bool,
    principal: sec.Principal,
    obs: sdk.trace.Context,
) !union(enum) {
    progress: struct { res: *sdk.Result, prog: wire.ingestion.Progress },
    http: HttpResponse,
} {
    const comp = uclient.callSyncCompletion(req_ptr, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| {
        if (!explicit_id) if (handle_opt) |h| {
            _ = cancelIngestConfirmed(uclient, h, principal, obs);
        };
        return .{ .http = try handlers_ops.makeOutcomeError(self, 503, @errorName(err), id_hex, wrote_durable) };
    };
    switch (comp) {
        .transport => |fail| {
            if (!explicit_id and !fail.outcome_unknown) if (handle_opt) |h| {
                _ = cancelIngestConfirmed(uclient, h, principal, obs);
            };
            return .{ .http = try handlers_ops.encodeCompletionWithPolicy(self, comp, id_hex, false, domain, wrote_durable, uclient) };
        },
        .result => |res| {
            switch (res.value()) {
                .ingest => |prog| return .{ .progress = .{ .res = res, .prog = prog } },
                .failure => |fail| {
                    if (!explicit_id and !fail.outcome_unknown) if (handle_opt) |h| {
                        _ = cancelIngestConfirmed(uclient, h, principal, obs);
                    };
                    return .{ .http = try handlers_ops.encodeCompletionWithPolicy(self, comp, id_hex, false, domain, wrote_durable, uclient) };
                },
                else => {
                    res.release();
                    if (!explicit_id) if (handle_opt) |h| {
                        _ = cancelIngestConfirmed(uclient, h, principal, obs);
                    };
                    return .{ .http = try handlers_ops.makeOutcomeError(self, 500, "unexpected_ingest_result", id_hex, wrote_durable) };
                },
            }
        },
    }
}

fn formatIngestProgressResponse(self: *Gateway, prog_in: wire.ingestion.Progress, domain: [16]u8, id_hex: []const u8, status_override: ?u16) !HttpResponse {
    var prog = prog_in;
    if (json_out.decodeHexFixed(16, id_hex)) |user_id| {
        prog.handle.id = user_id;
    } else |_| {}
    var out: std.Io.Writer.Allocating = .init(self.allocator);
    errdefer out.deinit();
    try json_out.writeIngestProgress(&out.writer, prog, domain);
    const extra = try handlers_ops.formatOutcomeHeaders(self, id_hex, false);
    errdefer if (extra) |eh| self.allocator.free(eh);
    return .{
        .status = status_override orelse json_out.httpStatusForIngestDecision(prog.decision),
        .extra_headers_owned = extra,
        .body = try out.toOwnedSlice(),
    };
}

fn makeItemDiagError(self: *Gateway, err: anyerror, prefix: []const u8, index: usize, diag: *const dsl.Diagnostic) !HttpResponse {
    const status = handlers_ops.clientErrorStatus(err);
    var out: std.Io.Writer.Allocating = .init(self.allocator);
    errdefer out.deinit();
    try out.writer.writeAll("{\"error\":");
    try json_out.writeJsonString(&out.writer, @errorName(err));
    try out.writer.print(",\"path\":\"{s}[{d}]\"", .{ prefix, index });
    if (diag.has_error) {
        try out.writer.writeAll(",\"detail\":");
        try json_out.writeJsonString(&out.writer, diag.message());
    }
    try out.writer.writeAll("}\n");
    return .{
        .status = status,
        .body = try out.toOwnedSlice(),
        .compressible = false,
    };
}

fn isNdjsonContentType(ct_opt: ?[]const u8) bool {
    const ct = ct_opt orelse return false;
    const semi = std.mem.indexOfScalar(u8, ct, ';') orelse ct.len;
    const media = std.mem.trim(u8, ct[0..semi], " \t");
    return std.ascii.eqlIgnoreCase(media, "application/x-ndjson") or
        std.ascii.eqlIgnoreCase(media, "application/ndjson");
}

fn appendUniqueKind(list_a: A, str_a: A, kinds_list: *std.ArrayList([]const u8), kind: []const u8) !void {
    for (kinds_list.items) |ek| {
        if (std.mem.eql(u8, ek, kind)) return;
    }
    try kinds_list.append(list_a, try str_a.dupe(u8, kind));
}

const EncodedItemSpan = struct {
    start: usize,
    len: usize,
};

const PendingItemError = union(enum) {
    none,
    diag: struct {
        err: anyerror,
        idx: usize,
        diag: dsl.Diagnostic,
    },
    forbidden,
    page_too_large,
    client_err: anyerror,
};

fn emitPendingItemError(self: *Gateway, pending: *const PendingItemError, prefix: []const u8) !HttpResponse {
    return switch (pending.*) {
        .none => unreachable,
        .diag => |d| makeItemDiagError(self, d.err, prefix, d.idx, &d.diag),
        .forbidden => self.makeJsonError(403, "forbidden", false, ""),
        .page_too_large => self.makeJsonError(413, "page_too_large", false, ""),
        .client_err => |err| self.makeJsonError(handlers_ops.clientErrorStatus(err), @errorName(err), false, ""),
    };
}

const BulkItemSink = union(enum) {
    bulk: struct {
        gpa: A,
        ma: A,
        encoded_buf: *std.ArrayList(u8),
        item_spans: *std.ArrayList(EncodedItemSpan),
        kinds_out: ?*std.ArrayList([]const u8),
    },
    ingest_page: *sdk.IngestPage,

    fn clear(self: *BulkItemSink) void {
        switch (self.*) {
            .bulk => |b| {
                b.encoded_buf.clearRetainingCapacity();
                b.item_spans.clearRetainingCapacity();
                if (b.kinds_out) |k| k.clearRetainingCapacity();
            },
            .ingest_page => |p| p.clear(),
        }
    }

    fn accept(
        self: *BulkItemSink,
        ia: A,
        domain: [16]u8,
        raw_item: std.json.Value,
        default_kind: ?[]const u8,
        vlimits: wire.values.Limits,
        principal: sec.Principal,
        item_idx: usize,
    ) !PendingItemError {
        var diag: dsl.Diagnostic = .{};
        const parsed_val = dsl.parseBulkItemValue(ia, domain, raw_item, default_kind, vlimits, &diag) catch |err| {
            return .{ .diag = .{ .err = err, .idx = item_idx, .diag = diag } };
        };
        const req_act: sec.Action = if (parsed_val.header.operation == .delete) .delete else .write;
        if (!principal.allows(req_act, parsed_val.header.key.kind)) {
            return .forbidden;
        }
        switch (self.*) {
            .bulk => |b| {
                if (b.kinds_out) |k| try appendUniqueKind(b.gpa, b.ma, k, parsed_val.header.key.kind);
                const start = b.encoded_buf.items.len;
                const item_len = sdk.IngestPage.encodeItem(
                    b.gpa,
                    .{ .header = parsed_val.header, .body = if (parsed_val.body) |*v| v else null },
                    vlimits,
                    b.encoded_buf,
                ) catch |err| return .{ .client_err = err };
                try b.item_spans.append(b.gpa, .{ .start = start, .len = item_len });
            },
            .ingest_page => |page| {
                const ok = page.append(.{ .header = parsed_val.header, .body = if (parsed_val.body) |*v| v else null }) catch |err| {
                    return .{ .client_err = err };
                };
                if (!ok) return .page_too_large;
            },
        }
        return .none;
    }
};

/// Single-SSOT streaming JSON envelope reader shared by `POST /v1/bulk`,
/// `POST /v1/entities/{kind}/_bulk`, and `POST /v1/ingest/append` (`ZS-378`).
///
/// Validates unknown keys, duplicate keys, `max_value_len`, and `max_json_depth`
/// uniformly while building zero throwaway DOM trees on replay or error paths.
const BulkEnvelopeReader = struct {
    const Mode = enum { bulk, ingest_append };

    const Scanned = struct {
        has_unknown_key: bool = false,
        id_val: ?std.json.Value = null,
        default_kind_val: ?std.json.Value = null,
        kinds_val: ?std.json.Value = null,
        epoch_val: ?std.json.Value = null,
        page_val: ?std.json.Value = null,
        first_val: ?std.json.Value = null,
        has_items: bool = false,
        items_is_array: bool = false,
        items_array_offset: usize = 0,
        item_count: usize = 0,
        need_replay_for_default_kind: bool = false,
        pending_err: PendingItemError = .none,
    };

    const ScanResult = union(enum) {
        ok: Scanned,
        http: HttpResponse,
    };

    fn scan(
        self: *Gateway,
        comptime mode: Mode,
        ma: A,
        item_scratch: *std.heap.ArenaAllocator,
        body: []const u8,
        domain: [16]u8,
        vlimits: wire.values.Limits,
        route_default_kind: ?[]const u8,
        principal: sec.Principal,
        sink: *BulkItemSink,
    ) !ScanResult {
        var scanner = std.json.Scanner.initCompleteInput(self.allocator, body);
        defer scanner.deinit();
        const max_val_len = body.len;
        const root_tt = scanner.peekNextTokenType() catch |err| return .{ .http = try handlers_ops.jsonParseErrorResponse(self, err) };
        if (root_tt != .object_begin) {
            defer _ = item_scratch.reset(.{ .retain_with_limit = 256 * 1024 });
            json_out.skipStrictValue(item_scratch.allocator(), &scanner, json_out.max_json_depth, max_val_len) catch |err| {
                return .{ .http = try handlers_ops.jsonParseErrorResponse(self, err) };
            };
            expectEndOfJson(&scanner) catch |err| return .{ .http = try handlers_ops.jsonParseErrorResponse(self, err) };
            return .{ .http = try self.makeJsonError(400, "invalid_json", false, "") };
        }
        _ = scanner.next() catch |err| return .{ .http = try handlers_ops.jsonParseErrorResponse(self, err) };

        var seen_keys: std.StringHashMapUnmanaged(void) = .empty;
        var out = Scanned{};
        var early_default_kind: ?[]const u8 = route_default_kind;

        while (true) {
            const key = (nextObjectKey(ma, &scanner, max_val_len) catch |err| return .{ .http = try handlers_ops.jsonParseErrorResponse(self, err) }) orelse break;
            if ((try seen_keys.getOrPut(ma, key)).found_existing) {
                return .{ .http = try handlers_ops.jsonParseErrorResponse(self, error.DuplicateField) };
            }
            if (std.mem.eql(u8, key, "id")) {
                out.id_val = json_out.parseValueFromScanner(ma, &scanner, json_out.max_json_depth, max_val_len) catch |err| {
                    return .{ .http = try handlers_ops.jsonParseErrorResponse(self, err) };
                };
            } else if (std.mem.eql(u8, key, "default_kind")) {
                const v = json_out.parseValueFromScanner(ma, &scanner, json_out.max_json_depth, max_val_len) catch |err| {
                    return .{ .http = try handlers_ops.jsonParseErrorResponse(self, err) };
                };
                out.default_kind_val = v;
                if (v == .string and v.string.len != 0 and std.unicode.utf8ValidateSlice(v.string)) {
                    early_default_kind = v.string;
                }
            } else if (mode == .bulk and std.mem.eql(u8, key, "kinds")) {
                out.kinds_val = json_out.parseValueFromScanner(ma, &scanner, json_out.max_json_depth, max_val_len) catch |err| {
                    return .{ .http = try handlers_ops.jsonParseErrorResponse(self, err) };
                };
            } else if (mode == .ingest_append and std.mem.eql(u8, key, "epoch")) {
                out.epoch_val = json_out.parseValueFromScanner(ma, &scanner, json_out.max_json_depth, max_val_len) catch |err| {
                    return .{ .http = try handlers_ops.jsonParseErrorResponse(self, err) };
                };
            } else if (mode == .ingest_append and std.mem.eql(u8, key, "page")) {
                out.page_val = json_out.parseValueFromScanner(ma, &scanner, json_out.max_json_depth, max_val_len) catch |err| {
                    return .{ .http = try handlers_ops.jsonParseErrorResponse(self, err) };
                };
            } else if (mode == .ingest_append and std.mem.eql(u8, key, "first")) {
                out.first_val = json_out.parseValueFromScanner(ma, &scanner, json_out.max_json_depth, max_val_len) catch |err| {
                    return .{ .http = try handlers_ops.jsonParseErrorResponse(self, err) };
                };
            } else if (std.mem.eql(u8, key, "items")) {
                out.has_items = true;
                const itt = scanner.peekNextTokenType() catch |err| return .{ .http = try handlers_ops.jsonParseErrorResponse(self, err) };
                if (itt != .array_begin) {
                    out.items_is_array = false;
                    defer _ = item_scratch.reset(.{ .retain_with_limit = 256 * 1024 });
                    json_out.skipStrictValue(item_scratch.allocator(), &scanner, json_out.max_json_depth, max_val_len) catch |err| {
                        return .{ .http = try handlers_ops.jsonParseErrorResponse(self, err) };
                    };
                    continue;
                }
                out.items_is_array = true;
                out.items_array_offset = scanner.cursor;
                _ = scanner.next() catch |err| return .{ .http = try handlers_ops.jsonParseErrorResponse(self, err) };
                if (scanner.stackHeight() > json_out.max_json_depth) {
                    return .{ .http = try self.makeJsonError(400, "json_too_deep", false, "") };
                }
                while (true) {
                    const elem_tt = scanner.peekNextTokenType() catch |err| return .{ .http = try handlers_ops.jsonParseErrorResponse(self, err) };
                    if (elem_tt == .array_end) {
                        _ = scanner.next() catch |err| return .{ .http = try handlers_ops.jsonParseErrorResponse(self, err) };
                        break;
                    }
                    const cur_idx = out.item_count;
                    out.item_count += 1;
                    defer _ = item_scratch.reset(.{ .retain_with_limit = 256 * 1024 });
                    const ia = item_scratch.allocator();
                    // On error or deferred default_kind replay, validate strictly without materializing DOM!
                    if (out.pending_err != .none or out.need_replay_for_default_kind) {
                        json_out.skipStrictValue(ia, &scanner, json_out.max_json_depth, max_val_len) catch |err| {
                            return .{ .http = try handlers_ops.jsonParseErrorResponse(self, err) };
                        };
                        continue;
                    }
                    const raw_item = json_out.parseValueFromScanner(ia, &scanner, json_out.max_json_depth, max_val_len) catch |err| {
                        return .{ .http = try handlers_ops.jsonParseErrorResponse(self, err) };
                    };
                    if (early_default_kind == null and out.default_kind_val == null and route_default_kind == null and raw_item == .object and raw_item.object.get("kind") == null) {
                        out.need_replay_for_default_kind = true;
                        sink.clear();
                        continue;
                    }
                    out.pending_err = try sink.accept(ia, domain, raw_item, early_default_kind, vlimits, principal, cur_idx);
                }
            } else {
                out.has_unknown_key = true;
                defer _ = item_scratch.reset(.{ .retain_with_limit = 256 * 1024 });
                json_out.skipStrictValue(item_scratch.allocator(), &scanner, json_out.max_json_depth, max_val_len) catch |err| {
                    return .{ .http = try handlers_ops.jsonParseErrorResponse(self, err) };
                };
            }
        }
        expectEndOfJson(&scanner) catch |err| return .{ .http = try handlers_ops.jsonParseErrorResponse(self, err) };
        return .{ .ok = out };
    }

    fn replayItems(
        self: *Gateway,
        item_scratch: *std.heap.ArenaAllocator,
        items_slice: []const u8,
        domain: [16]u8,
        effective_default_kind: ?[]const u8,
        vlimits: wire.values.Limits,
        principal: sec.Principal,
        sink: *BulkItemSink,
    ) !?HttpResponse {
        var rscan = std.json.Scanner.initCompleteInput(self.allocator, items_slice);
        defer rscan.deinit();
        _ = rscan.next() catch |err| return try handlers_ops.jsonParseErrorResponse(self, err);
        var replay_idx: usize = 0;
        while (true) {
            const elem_tt = rscan.peekNextTokenType() catch |err| return try handlers_ops.jsonParseErrorResponse(self, err);
            if (elem_tt == .array_end) break;
            const cur_idx = replay_idx;
            replay_idx += 1;
            defer _ = item_scratch.reset(.{ .retain_with_limit = 256 * 1024 });
            const ia = item_scratch.allocator();
            const raw_item = json_out.parseValueFromScanner(ia, &rscan, json_out.max_json_depth - 1, items_slice.len) catch |err| {
                return try handlers_ops.jsonParseErrorResponse(self, err);
            };
            const item_err = try sink.accept(ia, domain, raw_item, effective_default_kind, vlimits, principal, cur_idx);
            if (item_err != .none) return try emitPendingItemError(self, &item_err, "items");
        }
        return null;
    }
};

fn nextObjectKey(allocator: A, scanner: *std.json.Scanner, max_value_len: usize) !?[]const u8 {
    const tt = scanner.peekNextTokenType() catch |err| switch (err) {
        error.BufferUnderrun => unreachable,
        else => |e| return e,
    };
    if (tt == .object_end) {
        _ = scanner.next() catch |err| switch (err) {
            error.BufferUnderrun => unreachable,
            else => |e| return e,
        };
        return null;
    }
    const tok = try scanner.nextAllocMax(allocator, .alloc_if_needed, max_value_len);
    return switch (tok) {
        .string => |s| if (s.len > max_value_len) error.ValueTooLong else s,
        .allocated_string => |s| s,
        else => error.SyntaxError,
    };
}

fn expectEndOfJson(scanner: *std.json.Scanner) !void {
    const tok = scanner.next() catch |err| switch (err) {
        error.BufferUnderrun => unreachable,
        else => |e| return e,
    };
    if (tok != .end_of_document) return error.SyntaxError;
}

fn cloneIngestResults(aa: A, dst: *std.ArrayList(wire.ingestion.Item), src: []const wire.ingestion.Item, cap: usize) !void {
    for (src) |it| {
        if (dst.items.len >= cap) break;
        const dup_res = if (it.result.len != 0) try aa.dupe(u8, it.result) else &.{};
        try dst.append(aa, .{
            .ordinal = it.ordinal,
            .status = it.status,
            .digest = it.digest,
            .version = it.version,
            .result = dup_res,
        });
    }
}

pub fn handleBulk(
    self: *Gateway,
    ph: ParsedHeaders,
    body: []const u8,
    route_default_kind: ?[]const u8,
    principal: sec.Principal,
    obs: sdk.trace.Context,
) !HttpResponse {
    const uclient = principal.upstream_client;
    const domain = self.resolveDomainForClient(uclient) catch return self.makeJsonError(503, "client_not_ready", false, "");
    const hdr_key = ph.idempotency_key;

    const vlimits = uclient.defaultValueLimits();

    var meta_arena = std.heap.ArenaAllocator.init(self.allocator);
    defer meta_arena.deinit();
    const ma = meta_arena.allocator();

    var item_scratch = std.heap.ArenaAllocator.init(self.allocator);
    defer item_scratch.deinit();

    var kinds_list: std.ArrayList([]const u8) = .empty;
    defer kinds_list.deinit(self.allocator);
    var encoded_buf: std.ArrayList(u8) = .empty;
    defer encoded_buf.deinit(self.allocator);
    var item_spans: std.ArrayList(EncodedItemSpan) = .empty;
    defer item_spans.deinit(self.allocator);

    if (route_default_kind) |rk| {
        if (rk.len == 0 or !std.unicode.utf8ValidateSlice(rk)) {
            return self.makeJsonError(400, "invalid_default_kind", false, "");
        }
    }

    var user_ingest_id: [16]u8 = undefined;
    var explicit_id: bool = false;
    if (isNdjsonContentType(ph.content_type)) {
        const res_id = admin_mod.resolveTaskId(self.io, null, hdr_key) catch |err| return switch (err) {
            error.RngFailed => self.makeJsonError(500, "rng_failed", false, ""),
            error.ConflictingTaskId => self.makeJsonError(400, "conflicting_request_key", false, ""),
            else => self.makeJsonError(400, "invalid_ingest_id", false, ""),
        };
        user_ingest_id = res_id.id;
        explicit_id = res_id.explicit;
        var ndjson_sink = BulkItemSink{ .bulk = .{
            .gpa = self.allocator,
            .ma = ma,
            .encoded_buf = &encoded_buf,
            .item_spans = &item_spans,
            .kinds_out = &kinds_list,
        } };
        var line_it = std.mem.splitScalar(u8, body, '\n');
        var line_num: usize = 0;
        while (line_it.next()) |raw_line| {
            const trimmed = std.mem.trim(u8, raw_line, " \t\r");
            if (trimmed.len == 0) continue;
            const cur_idx = line_num;
            line_num += 1;
            defer _ = item_scratch.reset(.{ .retain_with_limit = 256 * 1024 });
            const ia = item_scratch.allocator();
            const parsed_line = json_out.parseStrictValueBorrowed(ia, trimmed) catch |err| {
                if (err == error.JsonTooDeep) return self.makeJsonError(400, "json_too_deep", false, "");
                var diag: dsl.Diagnostic = .{};
                diag.set("invalid JSON on NDJSON line", .{});
                return makeItemDiagError(self, err, "line", cur_idx, &diag);
            };
            const item_err = try ndjson_sink.accept(ia, domain, parsed_line, route_default_kind, vlimits, principal, cur_idx);
            if (item_err != .none) return emitPendingItemError(self, &item_err, "line");
        }
        if (item_spans.items.len == 0) return self.makeJsonError(400, "empty_items", false, "");
    } else {
        var inferred_kinds: std.ArrayList([]const u8) = .empty;
        defer inferred_kinds.deinit(self.allocator);
        var sink = BulkItemSink{ .bulk = .{
            .gpa = self.allocator,
            .ma = ma,
            .encoded_buf = &encoded_buf,
            .item_spans = &item_spans,
            .kinds_out = &inferred_kinds,
        } };
        const scanned = switch (try BulkEnvelopeReader.scan(self, .bulk, ma, &item_scratch, body, domain, vlimits, route_default_kind, principal, &sink)) {
            .http => |h| return h,
            .ok => |s| s,
        };
        if (scanned.has_unknown_key) return self.makeJsonError(400, "unknown_field", false, "");

        var effective_default_kind: ?[]const u8 = route_default_kind;
        if (scanned.default_kind_val) |dkv| {
            if (dkv != .string or dkv.string.len == 0 or !std.unicode.utf8ValidateSlice(dkv.string)) {
                return self.makeJsonError(400, "invalid_default_kind", false, "");
            }
            if (route_default_kind) |rk| {
                if (!std.mem.eql(u8, rk, dkv.string)) return self.makeJsonError(400, "conflicting_kind", false, "");
            }
            effective_default_kind = dkv.string;
        }

        if (!scanned.has_items) return self.makeJsonError(400, "missing_items", false, "");
        if (!scanned.items_is_array or scanned.item_count == 0) return self.makeJsonError(400, "empty_items", false, "");

        if (scanned.kinds_val) |kv| {
            if (kv != .array or kv.array.items.len == 0) return self.makeJsonError(400, "invalid_kinds", false, "");
            for (kv.array.items) |k| {
                if (k != .string or k.string.len == 0 or !std.unicode.utf8ValidateSlice(k.string)) return self.makeJsonError(400, "invalid_kinds", false, "");
                if (!principal.allows(.write, k.string) and !principal.allows(.delete, k.string)) {
                    return self.makeJsonError(403, "forbidden", false, "");
                }
                try appendUniqueKind(self.allocator, ma, &kinds_list, k.string);
            }
        }

        const res_id = admin_mod.resolveTaskId(self.io, scanned.id_val, hdr_key) catch |err| return switch (err) {
            error.RngFailed => self.makeJsonError(500, "rng_failed", false, ""),
            error.ConflictingTaskId => self.makeJsonError(400, "conflicting_request_key", false, ""),
            else => self.makeJsonError(400, "invalid_ingest_id", false, ""),
        };
        user_ingest_id = res_id.id;
        explicit_id = res_id.explicit;

        if (scanned.need_replay_for_default_kind) {
            sink.bulk.kinds_out = if (scanned.kinds_val == null) &kinds_list else null;
            if (try BulkEnvelopeReader.replayItems(
                self,
                &item_scratch,
                body[scanned.items_array_offset..],
                domain,
                effective_default_kind,
                vlimits,
                principal,
                &sink,
            )) |http_err| return http_err;
        } else {
            if (scanned.pending_err != .none) return emitPendingItemError(self, &scanned.pending_err, "items");
            if (scanned.kinds_val == null) {
                try kinds_list.appendSlice(self.allocator, inferred_kinds.items);
            }
        }
    }

    const total_planned_items = item_spans.items.len;
    const wire_ingest_id = effectiveScopedId(principal, user_ingest_id);
    var id_hex_buf: [32]u8 = undefined;
    const id_hex = json_out.encodeHexBuf(&id_hex_buf, &user_ingest_id);

    var handle: wire.ingestion.Handle = undefined;
    var chain: [32]u8 = @splat(0);
    var append_slots: u32 = 1;
    var wrote_durable = false;
    var already_sealed = false;
    var wait_terminal_target: u64 = total_planned_items;
    {
        var req: ?*sdk.Request = sdk.Request.ingest(
            uclient.environment(),
            .{ .begin = .{ .id = wire_ingest_id, .kinds = kinds_list.items } },
            uclient.defaultInputLimit(),
        ) catch |err| return self.makeJsonError(handlers_ops.clientErrorStatus(err), @errorName(err), false, "");
        defer if (req) |r| r.release();
        switch (try callBulkStep(self, uclient, &req, id_hex, domain, explicit_id, null, false, principal, obs)) {
            .http => |h| return h,
            .progress => |p| {
                defer p.res.release();
                if (p.prog.decision != .accepted) {
                    return formatIngestProgressResponse(self, p.prog, domain, id_hex, null);
                }
                switch (p.prog.phase) {
                    .sealed => {
                        wrote_durable = true;
                        if (p.prog.complete()) {
                            return formatIngestProgressResponse(self, p.prog, domain, id_hex, 200);
                        }
                        already_sealed = true;
                        wait_terminal_target = p.prog.received;
                    },
                    .cancelled, .failed => {
                        return formatIngestProgressResponse(self, p.prog, domain, id_hex, 409);
                    },
                    .open => {
                        if (p.prog.pages > 0) wrote_durable = true;
                    },
                }
                handle = p.prog.handle;
                chain = p.prog.chain;
                append_slots = @max(p.prog.append_slots, 1);
            },
        }
    }

    var results_arena = std.heap.ArenaAllocator.init(self.allocator);
    defer results_arena.deinit();
    const ra = results_arena.allocator();
    var collected_items: std.ArrayList(wire.ingestion.Item) = .empty;

    if (!already_sealed) {
        const page = sdk.IngestPage.create(
            uclient.environment(),
            uclient.defaultInputLimit(),
            uclient.defaultValueLimits(),
        ) catch |err| {
            if (!explicit_id) _ = cancelIngestConfirmed(uclient, handle, principal, obs);
            return handlers_ops.makeOutcomeError(self, 503, @errorName(err), id_hex, wrote_durable);
        };
        defer page.destroy();

        var pipe = sdk.IngestPipeline.init(self.io, uclient, handle, chain, @as(usize, append_slots), wrote_durable);
        defer pipe.deinit();

        const DrainOutcome = union(enum) {
            ok: void,
            http: HttpResponse,
        };
        const BulkDriver = struct {
            gw: *Gateway,
            uclient: *sdk.Client,
            pipe: *sdk.IngestPipeline,
            ra: A,
            collected: *std.ArrayList(wire.ingestion.Item),
            cap: usize,
            id_hex: []const u8,
            domain: [16]u8,
            explicit_id: bool,
            principal: sec.Principal,
            obs: sdk.trace.Context,

            fn drainOldest(d: *@This()) !DrainOutcome {
                switch (d.pipe.drainOldest()) {
                    .accepted => |a_ev| {
                        defer a_ev.result.release();
                        try cloneIngestResults(d.ra, d.collected, a_ev.progress.results, d.cap);
                        return .ok;
                    },
                    .rejected_progress => |r_ev| {
                        defer r_ev.result.release();
                        d.pipe.drainRemaining(true);
                        if (!d.explicit_id and r_ev.progress.phase == .open) {
                            _ = cancelIngestConfirmed(d.uclient, d.pipe.handle, d.principal, d.obs);
                        }
                        return .{ .http = try formatIngestProgressResponse(d.gw, r_ev.progress, d.domain, d.id_hex, null) };
                    },
                    .missing_completion => {
                        const had_other_inflight = d.pipe.hasInFlight();
                        d.pipe.drainRemaining(true);
                        return .{ .http = try handlers_ops.makeOutcomeError(d.gw, 500, "missing_completion", d.id_hex, d.pipe.wrote_durable or had_other_inflight) };
                    },
                    .completion => |comp| switch (comp) {
                        .transport => |fail| {
                            const had_other_inflight = d.pipe.hasInFlight();
                            d.pipe.drainRemaining(true);
                            const unknown = d.pipe.wrote_durable or had_other_inflight or fail.outcome_unknown;
                            if (!d.explicit_id and !unknown) {
                                _ = cancelIngestConfirmed(d.uclient, d.pipe.handle, d.principal, d.obs);
                            }
                            return .{ .http = try handlers_ops.encodeCompletionWithPolicy(d.gw, comp, d.id_hex, false, d.domain, d.pipe.wrote_durable or had_other_inflight, d.uclient) };
                        },
                        .result => |res| switch (res.value()) {
                            .failure => |fail| {
                                const had_other_inflight = d.pipe.hasInFlight();
                                d.pipe.drainRemaining(true);
                                const unknown = d.pipe.wrote_durable or had_other_inflight or fail.outcome_unknown;
                                if (!d.explicit_id and !unknown) {
                                    _ = cancelIngestConfirmed(d.uclient, d.pipe.handle, d.principal, d.obs);
                                }
                                return .{ .http = try handlers_ops.encodeCompletionWithPolicy(d.gw, comp, d.id_hex, false, d.domain, d.pipe.wrote_durable or had_other_inflight, d.uclient) };
                            },
                            else => {
                                res.release();
                                const had_other_inflight = d.pipe.hasInFlight();
                                d.pipe.drainRemaining(true);
                                if (!d.explicit_id) {
                                    _ = cancelIngestConfirmed(d.uclient, d.pipe.handle, d.principal, d.obs);
                                }
                                return .{ .http = try handlers_ops.makeOutcomeError(d.gw, 500, "unexpected_ingest_result", d.id_hex, d.pipe.wrote_durable or had_other_inflight) };
                            },
                        },
                    },
                }
            }

            fn submitPage(d: *@This(), req_ptr: *?*sdk.Request) !DrainOutcome {
                if (d.pipe.isFull()) {
                    switch (try d.drainOldest()) {
                        .ok => {},
                        .http => |h| return .{ .http = h },
                    }
                }
                const opts = Gateway.sdkCallOptsFor(d.uclient, d.obs, d.principal);
                while (true) {
                    const submitted = d.pipe.trySubmit(req_ptr, opts) catch |err| {
                        const had_inflight = d.pipe.hasInFlight();
                        d.pipe.drainRemaining(false);
                        if (!d.explicit_id) _ = cancelIngestConfirmed(d.uclient, d.pipe.handle, d.principal, d.obs);
                        return .{ .http = try handlers_ops.makeOutcomeError(d.gw, 503, @errorName(err), d.id_hex, d.pipe.wrote_durable or had_inflight) };
                    };
                    if (submitted) return .ok;
                    switch (try d.drainOldest()) {
                        .ok => continue,
                        .http => |h| return .{ .http = h },
                    }
                }
            }

            fn abortClientError(d: *@This(), status: u16, code: []const u8) !HttpResponse {
                const had_inflight = d.pipe.hasInFlight();
                d.pipe.drainRemaining(false);
                if (!d.explicit_id) _ = cancelIngestConfirmed(d.uclient, d.pipe.handle, d.principal, d.obs);
                return handlers_ops.makeOutcomeError(d.gw, status, code, d.id_hex, d.pipe.wrote_durable or had_inflight);
            }
        };

        var driver = BulkDriver{
            .gw = self,
            .uclient = uclient,
            .pipe = &pipe,
            .ra = ra,
            .collected = &collected_items,
            .cap = total_planned_items,
            .id_hex = id_hex,
            .domain = domain,
            .explicit_id = explicit_id,
            .principal = principal,
            .obs = obs,
        };

        var page_ordinal: u64 = 0;
        var page_first: u64 = 0;
        var total_items: u64 = 0;

        for (item_spans.items) |span| {
            const encoded_item = encoded_buf.items[span.start .. span.start + span.len];
            const fit = page.appendEncoded(encoded_item) catch |err| {
                return driver.abortClientError(handlers_ops.clientErrorStatus(err), @errorName(err));
            };
            if (!fit) {
                if (page.count() == 0) {
                    return driver.abortClientError(413, "item_too_large");
                }
                const flushed = page.count();
                var req: ?*sdk.Request = sdk.Request.fromIngestPage(page, .{ .handle = pipe.handle, .page = page_ordinal, .first = page_first }) catch |err| {
                    return driver.abortClientError(handlers_ops.clientErrorStatus(err), @errorName(err));
                };
                defer if (req) |r| r.release();
                switch (try driver.submitPage(&req)) {
                    .ok => {},
                    .http => |h| return h,
                }
                page_ordinal += 1;
                page_first += flushed;
                page.clear();
                if (!(page.appendEncoded(encoded_item) catch |err| {
                    return driver.abortClientError(handlers_ops.clientErrorStatus(err), @errorName(err));
                })) {
                    return driver.abortClientError(413, "item_too_large");
                }
            }
            total_items += 1;
        }

        if (page.count() != 0) {
            var req: ?*sdk.Request = sdk.Request.fromIngestPage(page, .{ .handle = pipe.handle, .page = page_ordinal, .first = page_first }) catch |err| {
                return driver.abortClientError(handlers_ops.clientErrorStatus(err), @errorName(err));
            };
            defer if (req) |r| r.release();
            switch (try driver.submitPage(&req)) {
                .ok => {},
                .http => |h| return h,
            }
            page_ordinal += 1;
        }

        // Drain all remaining pipelined append pages in strict page order before `seal_ingest`.
        while (pipe.hasInFlight()) {
            switch (try driver.drainOldest()) {
                .ok => {},
                .http => |h| return h,
            }
        }
        handle = pipe.handle;
        chain = pipe.chain;
        wrote_durable = pipe.wrote_durable;

        {
            var req: ?*sdk.Request = sdk.Request.ingest(
                uclient.environment(),
                .{ .seal = .{ .handle = handle, .pages = page_ordinal, .items = total_items, .digest = chain } },
                uclient.defaultInputLimit(),
            ) catch |err| {
                if (!explicit_id) _ = cancelIngestConfirmed(uclient, handle, principal, obs);
                return handlers_ops.makeOutcomeError(self, handlers_ops.clientErrorStatus(err), @errorName(err), id_hex, wrote_durable);
            };
            defer if (req) |r| r.release();
            switch (try callBulkStep(self, uclient, &req, id_hex, domain, explicit_id, handle, wrote_durable, principal, obs)) {
                .http => |h| return h,
                .progress => |p| {
                    defer p.res.release();
                    wrote_durable = true;
                    if (p.prog.decision != .accepted) {
                        if (!explicit_id and p.prog.phase == .open) _ = cancelIngestConfirmed(uclient, handle, principal, obs);
                        return formatIngestProgressResponse(self, p.prog, domain, id_hex, null);
                    }
                    if (p.prog.complete()) {
                        var final_prog = p.prog;
                        if (collected_items.items.len != 0) {
                            final_prog.results = collected_items.items;
                        }
                        return formatIngestProgressResponse(self, final_prog, domain, id_hex, 200);
                    }
                },
            }
        }
        wait_terminal_target = total_items;
    }

    var get_req: ?*sdk.Request = sdk.Request.ingest(
        uclient.environment(),
        .{ .get = .{ .id = wire_ingest_id, .from = 0, .wait_for_terminal = wait_terminal_target } },
        uclient.defaultInputLimit(),
    ) catch |err| return handlers_ops.makeOutcomeError(self, handlers_ops.clientErrorStatus(err), @errorName(err), id_hex, true);
    defer if (get_req) |r| r.release();
    const comp = uclient.callSyncCompletion(&get_req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| {
        return handlers_ops.makeOutcomeError(self, 503, @errorName(err), id_hex, true);
    };
    return handlers_ops.encodeCompletionWithPolicy(self, comp, id_hex, false, domain, true, uclient);
}

pub fn handleIngestBegin(self: *Gateway, hdr_key: ?[]const u8, body: []const u8, principal: sec.Principal, obs: sdk.trace.Context) !HttpResponse {
    const uclient = principal.upstream_client;
    const domain = self.resolveDomainForClient(uclient) catch return self.makeJsonError(503, "client_not_ready", false, "");
    var parse_arena = std.heap.ArenaAllocator.init(self.allocator);
    defer parse_arena.deinit();
    const parsed_val = json_out.parseStrictValueBorrowed(parse_arena.allocator(), body) catch |err| {
        return handlers_ops.jsonParseErrorResponse(self, err);
    };
    if (parsed_val != .object) return self.makeJsonError(400, "invalid_json", false, "");
    const o = parsed_val.object;
    json_out.checkAllowedKeys(o, &.{ "id", "kinds" }) catch return self.makeJsonError(400, "unknown_field", false, "");
    const kv = o.get("kinds") orelse return self.makeJsonError(400, "missing_kinds", false, "");
    if (kv != .array or kv.array.items.len == 0) return self.makeJsonError(400, "invalid_kinds", false, "");
    const kinds = try self.allocator.alloc([]const u8, kv.array.items.len);
    defer self.allocator.free(kinds);
    for (kv.array.items, kinds) |item, *dst| {
        if (item != .string or item.string.len == 0 or !std.unicode.utf8ValidateSlice(item.string)) return self.makeJsonError(400, "invalid_kinds", false, "");
        if (!principal.allows(.write, item.string) and !principal.allows(.delete, item.string)) {
            return self.makeJsonError(403, "forbidden", false, "");
        }
        dst.* = item.string;
    }
    const resolved = admin_mod.resolveTaskId(self.io, o.get("id"), hdr_key) catch |err| return switch (err) {
        error.RngFailed => self.makeJsonError(500, "rng_failed", false, ""),
        error.ConflictingTaskId => self.makeJsonError(400, "conflicting_request_key", false, ""),
        else => self.makeJsonError(400, "invalid_ingest_id", false, ""),
    };
    const user_id = resolved.id;
    const wire_id = effectiveScopedId(principal, user_id);
    var id_hex_buf: [32]u8 = undefined;
    const id_hex = json_out.encodeHexBuf(&id_hex_buf, &user_id);

    var req: ?*sdk.Request = sdk.Request.ingest(uclient.environment(), .{ .begin = .{ .id = wire_id, .kinds = kinds } }, uclient.defaultInputLimit()) catch |err| {
        return self.makeJsonError(handlers_ops.clientErrorStatus(err), @errorName(err), false, "");
    };
    defer if (req) |r| r.release();
    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| return handlers_ops.makeOutcomeError(self, 503, @errorName(err), id_hex, false);
    return handlers_ops.encodeCompletion(self, comp, id_hex, false, domain, uclient);
}

pub fn handleIngestAppend(self: *Gateway, body: []const u8, principal: sec.Principal, obs: sdk.trace.Context) !HttpResponse {
    const uclient = principal.upstream_client;
    const domain = self.resolveDomainForClient(uclient) catch return self.makeJsonError(503, "client_not_ready", false, "");
    const vlimits = uclient.defaultValueLimits();

    const page = sdk.IngestPage.create(uclient.environment(), uclient.defaultInputLimit(), vlimits) catch |err| {
        return self.makeJsonError(503, @errorName(err), false, "");
    };
    defer page.destroy();
    page.ensureCapacity(body.len) catch {};

    var meta_arena = std.heap.ArenaAllocator.init(self.allocator);
    defer meta_arena.deinit();
    const ma = meta_arena.allocator();

    var item_scratch = std.heap.ArenaAllocator.init(self.allocator);
    defer item_scratch.deinit();

    var sink = BulkItemSink{ .ingest_page = page };
    const scanned = switch (try BulkEnvelopeReader.scan(self, .ingest_append, ma, &item_scratch, body, domain, vlimits, null, principal, &sink)) {
        .http => |h| return h,
        .ok => |s| s,
    };

    if (scanned.has_unknown_key) return self.makeJsonError(400, "unknown_field", false, "");
    const id_s = if (scanned.id_val) |v| (if (v == .string) v.string else return self.makeJsonError(400, "invalid_id", false, "")) else return self.makeJsonError(400, "missing_id", false, "");
    const user_id = json_out.decodeHexFixed(16, id_s) catch return self.makeJsonError(400, "invalid_id", false, "");
    const wire_id = effectiveScopedId(principal, user_id);
    var id_hex_buf: [32]u8 = undefined;
    const id_hex = json_out.encodeHexBuf(&id_hex_buf, &user_id);
    const epoch = json_out.jsonToUnsigned(u64, scanned.epoch_val orelse return self.makeJsonError(400, "missing_epoch", false, "")) catch return self.makeJsonError(400, "invalid_epoch", false, "");
    const page_num = json_out.jsonToUnsigned(u64, scanned.page_val orelse return self.makeJsonError(400, "missing_page", false, "")) catch return self.makeJsonError(400, "invalid_page", false, "");
    const first = json_out.jsonToUnsigned(u64, scanned.first_val orelse return self.makeJsonError(400, "missing_first", false, "")) catch return self.makeJsonError(400, "invalid_first", false, "");
    var default_kind: ?[]const u8 = null;
    if (scanned.default_kind_val) |dkv| {
        if (dkv != .string or dkv.string.len == 0 or !std.unicode.utf8ValidateSlice(dkv.string)) {
            return self.makeJsonError(400, "invalid_default_kind", false, "");
        }
        default_kind = dkv.string;
    }
    if (!scanned.has_items) return self.makeJsonError(400, "missing_items", false, "");
    if (!scanned.items_is_array or scanned.item_count == 0) {
        return self.makeJsonError(400, "invalid_ingest_append", false, "");
    }

    if (scanned.need_replay_for_default_kind) {
        if (try BulkEnvelopeReader.replayItems(
            self,
            &item_scratch,
            body[scanned.items_array_offset..],
            domain,
            default_kind,
            vlimits,
            principal,
            &sink,
        )) |http_err| return http_err;
    } else if (scanned.pending_err != .none) {
        return emitPendingItemError(self, &scanned.pending_err, "items");
    }

    var req: ?*sdk.Request = sdk.Request.fromIngestPage(page, .{
        .handle = .{ .id = wire_id, .epoch = epoch },
        .page = page_num,
        .first = first,
    }) catch |err| return self.makeJsonError(handlers_ops.clientErrorStatus(err), @errorName(err), false, "");
    defer if (req) |r| r.release();
    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| return handlers_ops.makeOutcomeError(self, 503, @errorName(err), id_hex, false);
    return handlers_ops.encodeCompletion(self, comp, id_hex, false, domain, uclient);
}

pub fn handleIngestSeal(self: *Gateway, body: []const u8, principal: sec.Principal, obs: sdk.trace.Context) !HttpResponse {
    const uclient = principal.upstream_client;
    const domain = self.resolveDomainForClient(uclient) catch return self.makeJsonError(503, "client_not_ready", false, "");
    var parse_arena = std.heap.ArenaAllocator.init(self.allocator);
    defer parse_arena.deinit();
    const parsed_val = json_out.parseStrictValueBorrowed(parse_arena.allocator(), body) catch |err| {
        return handlers_ops.jsonParseErrorResponse(self, err);
    };
    if (parsed_val != .object) return self.makeJsonError(400, "invalid_json", false, "");
    const o = parsed_val.object;
    json_out.checkAllowedKeys(o, &.{ "id", "epoch", "pages", "items", "digest" }) catch return self.makeJsonError(400, "unknown_field", false, "");
    const id_s = if (o.get("id")) |v| (if (v == .string) v.string else return self.makeJsonError(400, "invalid_id", false, "")) else return self.makeJsonError(400, "missing_id", false, "");
    const user_id = json_out.decodeHexFixed(16, id_s) catch return self.makeJsonError(400, "invalid_id", false, "");
    const wire_id = effectiveScopedId(principal, user_id);
    var id_hex_buf: [32]u8 = undefined;
    const id_hex = json_out.encodeHexBuf(&id_hex_buf, &user_id);
    const dig_s = if (o.get("digest")) |v| (if (v == .string) v.string else return self.makeJsonError(400, "invalid_digest", false, "")) else return self.makeJsonError(400, "missing_digest", false, "");
    const digest = json_out.decodeHexFixed(32, dig_s) catch return self.makeJsonError(400, "invalid_digest", false, "");
    const epoch = json_out.jsonToUnsigned(u64, o.get("epoch") orelse return self.makeJsonError(400, "missing_epoch", false, "")) catch return self.makeJsonError(400, "invalid_epoch", false, "");
    const pages = json_out.jsonToUnsigned(u64, o.get("pages") orelse return self.makeJsonError(400, "missing_pages", false, "")) catch return self.makeJsonError(400, "invalid_pages", false, "");
    const items = json_out.jsonToUnsigned(u64, o.get("items") orelse return self.makeJsonError(400, "missing_items", false, "")) catch return self.makeJsonError(400, "invalid_items", false, "");

    var req: ?*sdk.Request = sdk.Request.ingest(
        uclient.environment(),
        .{ .seal = .{ .handle = .{ .id = wire_id, .epoch = epoch }, .pages = pages, .items = items, .digest = digest } },
        uclient.defaultInputLimit(),
    ) catch |err| return self.makeJsonError(handlers_ops.clientErrorStatus(err), @errorName(err), false, "");
    defer if (req) |r| r.release();
    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| return handlers_ops.makeOutcomeError(self, 503, @errorName(err), id_hex, false);
    return handlers_ops.encodeCompletion(self, comp, id_hex, false, domain, uclient);
}

pub fn handleIngestCancel(self: *Gateway, body: []const u8, principal: sec.Principal, obs: sdk.trace.Context) !HttpResponse {
    const uclient = principal.upstream_client;
    const domain = self.resolveDomainForClient(uclient) catch return self.makeJsonError(503, "client_not_ready", false, "");
    var parse_arena = std.heap.ArenaAllocator.init(self.allocator);
    defer parse_arena.deinit();
    const parsed_val = json_out.parseStrictValueBorrowed(parse_arena.allocator(), body) catch |err| {
        return handlers_ops.jsonParseErrorResponse(self, err);
    };
    if (parsed_val != .object) return self.makeJsonError(400, "invalid_json", false, "");
    const o = parsed_val.object;
    json_out.checkAllowedKeys(o, &.{ "id", "epoch" }) catch return self.makeJsonError(400, "unknown_field", false, "");
    const id_s = if (o.get("id")) |v| (if (v == .string) v.string else return self.makeJsonError(400, "invalid_id", false, "")) else return self.makeJsonError(400, "missing_id", false, "");
    const user_id = json_out.decodeHexFixed(16, id_s) catch return self.makeJsonError(400, "invalid_id", false, "");
    const wire_id = effectiveScopedId(principal, user_id);
    var id_hex_buf: [32]u8 = undefined;
    const id_hex = json_out.encodeHexBuf(&id_hex_buf, &user_id);
    const epoch = json_out.jsonToUnsigned(u64, o.get("epoch") orelse return self.makeJsonError(400, "missing_epoch", false, "")) catch return self.makeJsonError(400, "invalid_epoch", false, "");

    var req: ?*sdk.Request = sdk.Request.ingest(
        uclient.environment(),
        .{ .cancel = .{ .id = wire_id, .epoch = epoch } },
        uclient.defaultInputLimit(),
    ) catch |err| return self.makeJsonError(handlers_ops.clientErrorStatus(err), @errorName(err), false, "");
    defer if (req) |r| r.release();
    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| return handlers_ops.makeOutcomeError(self, 503, @errorName(err), id_hex, false);
    return handlers_ops.encodeCompletion(self, comp, id_hex, false, domain, uclient);
}

pub fn handleIngestGet(self: *Gateway, id_hex_in: []const u8, query: []const u8, is_head: bool, principal: sec.Principal, obs: sdk.trace.Context) !HttpResponse {
    const uclient = principal.upstream_client;
    const domain = self.resolveDomainForClient(uclient) catch return self.makeJsonError(503, "client_not_ready", is_head, "");
    const user_id = json_out.decodeHexFixed(16, id_hex_in) catch return self.makeJsonError(400, "invalid_ingest_id", is_head, "");
    const wire_id = effectiveScopedId(principal, user_id);
    var id_hex_buf: [32]u8 = undefined;
    const id_hex = json_out.encodeHexBuf(&id_hex_buf, &user_id);
    const q = http_parse.parseIngestGetQuery(query) catch return self.makeJsonError(400, "invalid_query_param", is_head, "");

    var req: ?*sdk.Request = sdk.Request.ingest(
        uclient.environment(),
        .{ .get = .{ .id = wire_id, .from = q.from, .wait_for_terminal = q.wait_for_terminal } },
        uclient.defaultInputLimit(),
    ) catch |err| return self.makeJsonError(handlers_ops.clientErrorStatus(err), @errorName(err), is_head, "");
    defer if (req) |r| r.release();
    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| return self.makeJsonError(503, @errorName(err), is_head, "");
    return handlers_ops.encodeCompletion(self, comp, id_hex, is_head, domain, uclient);
}

test "ZS-376 effectiveScopedId preserves raw IDs for iam_delegated principals and scopes shared static tokens" {
    const dummy_client: *sdk.Client = @ptrFromInt(0x1000);
    const uid = [16]u8{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    const iam_p = sec.Principal{
        .client_id = "user:admin",
        .permissions = .{ .read = true, .write = true, .admin = true },
        .kinds = null,
        .upstream_client = dummy_client,
        .shared_upstream = true,
        .authenticated_token = true,
        .iam_delegated = true,
    };
    const static_shared = sec.Principal{
        .client_id = "tenant-a",
        .permissions = .{ .read = true, .write = true, .admin = false },
        .kinds = null,
        .upstream_client = dummy_client,
        .shared_upstream = true,
        .authenticated_token = true,
        .iam_delegated = false,
    };
    try std.testing.expectEqualSlices(u8, &uid, &effectiveScopedId(iam_p, uid));
    try std.testing.expect(!std.mem.eql(u8, &uid, &effectiveScopedId(static_shared, uid)));
}
