//! Runtime Collection REST API (`/v1/collections`, `/v1/collections/{kind}`) and
//! Text Analysis API (`POST /v1/analyze`) handlers for `burnish-http` (`ZS-329`).
//!
//! Boundary invariant (`AGENTS.md §1`, `DESIGN-PLATFORM §1`):
//! - Strictly consumes ONLY `std`, `burnish_client`, and sibling `http_gateway` modules.
//! - Zero `src/core/` or `src/product/` imports (enforced by `architecture_guard_test.zig`).
const std = @import("std");
const A = std.mem.Allocator;
const sdk = @import("sdk_client.zig").sdk;
const wire = sdk.protocol;
const json_out = @import("json_out.zig");
const sec = @import("security.zig");
const admin_mod = @import("admin.zig");
const http_parse = @import("http_parse.zig");
const handlers_ops = @import("handlers_ops.zig");
const server = @import("server.zig");

const Gateway = server.Gateway;
const HttpResponse = http_parse.HttpResponse;
const ParsedHeaders = http_parse.ParsedHeaders;

fn writeJsonSubObject(a: A, obj: std.json.ObjectMap, exclude_keys: []const []const u8) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(a);
    errdefer out.deinit();
    const w = &out.writer;
    try w.writeByte('{');
    var first = true;
    var it = obj.iterator();
    while (it.next()) |kv| {
        var skip = false;
        for (exclude_keys) |ex| {
            if (std.mem.eql(u8, kv.key_ptr.*, ex)) {
                skip = true;
                break;
            }
        }
        if (skip) continue;
        if (!first) try w.writeByte(',');
        first = false;
        try json_out.writeJsonString(w, kv.key_ptr.*);
        try w.writeByte(':');
        try std.json.Stringify.value(kv.value_ptr.*, .{}, w);
    }
    try w.writeByte('}');
    return out.toOwnedSlice();
}

pub fn handleListCollections(
    self: *Gateway,
    query: []const u8,
    is_head: bool,
    principal: sec.Principal,
    obs: sdk.trace.Context,
) !HttpResponse {
    if (query.len != 0) return self.makeJsonError(400, "unexpected_query_param", is_head, "");
    const uclient = principal.upstream_client;
    const domain = self.resolveDomainForClient(uclient) catch return self.makeJsonError(503, "client_not_ready", is_head, "");

    var req: ?*sdk.Request = sdk.Request.listCollections(
        uclient.environment(),
        .{ .domain = domain },
        uclient.defaultInputLimit(),
    ) catch |err| return self.makeJsonError(handlers_ops.clientErrorStatus(err), @errorName(err), is_head, "");
    defer if (req) |r| r.release();

    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| {
        return self.makeJsonError(503, @errorName(err), is_head, "");
    };
    switch (comp) {
        .result => |res| {
            if (res.value() == .collections) {
                defer res.release();
                const list = res.value().collections;
                var out: std.Io.Writer.Allocating = .init(self.allocator);
                errdefer out.deinit();
                try out.writer.writeAll("{\"collections\":[");
                var written: usize = 0;
                for (list.collections) |col| {
                    if (!principal.allows(.read, col.kind)) continue;
                    if (written != 0) try out.writer.writeByte(',');
                    try json_out.writeCollectionInfoObject(&out.writer, col);
                    written += 1;
                }
                try out.writer.writeAll("]}\n");
                return .{
                    .status = 200,
                    .body = try out.toOwnedSlice(),
                    .is_head = is_head,
                };
            }
            return handlers_ops.encodeCompletion(self, .{ .result = res }, null, is_head, domain, uclient);
        },
        .transport => return handlers_ops.encodeCompletion(self, comp, null, is_head, domain, uclient),
    }
}

pub fn handleGetCollection(
    self: *Gateway,
    kind: []const u8,
    query: []const u8,
    is_head: bool,
    principal: sec.Principal,
    obs: sdk.trace.Context,
) !HttpResponse {
    if (query.len != 0) return self.makeJsonError(400, "unexpected_query_param", is_head, "");
    const uclient = principal.upstream_client;
    const domain = self.resolveDomainForClient(uclient) catch return self.makeJsonError(503, "client_not_ready", is_head, "");

    var req: ?*sdk.Request = sdk.Request.getCollection(
        uclient.environment(),
        .{ .domain = domain, .kind = kind },
        uclient.defaultInputLimit(),
    ) catch |err| return self.makeJsonError(handlers_ops.clientErrorStatus(err), @errorName(err), is_head, "");
    defer if (req) |r| r.release();

    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| {
        return self.makeJsonError(503, @errorName(err), is_head, "");
    };
    switch (comp) {
        .result => |res| {
            if (res.value() == .collection_get) {
                defer res.release();
                const gr = res.value().collection_get;
                if (!gr.found) return self.makeJsonError(404, "collection_not_found", is_head, "");
                var out: std.Io.Writer.Allocating = .init(self.allocator);
                errdefer out.deinit();
                try json_out.writeCollectionInfo(&out.writer, gr.collection.?);
                return .{
                    .status = 200,
                    .body = try out.toOwnedSlice(),
                    .is_head = is_head,
                };
            }
            return handlers_ops.encodeCompletion(self, .{ .result = res }, null, is_head, domain, uclient);
        },
        .transport => return handlers_ops.encodeCompletion(self, comp, null, is_head, domain, uclient),
    }
}

pub fn handleCreateCollection(
    self: *Gateway,
    kind: []const u8,
    query: []const u8,
    body: []const u8,
    principal: sec.Principal,
    obs: sdk.trace.Context,
) !HttpResponse {
    if (query.len != 0) return self.makeJsonError(400, "unexpected_query_param", false, "");
    if (body.len == 0) return self.makeJsonError(400, "missing_body", false, "");

    var parse_arena = std.heap.ArenaAllocator.init(self.allocator);
    defer parse_arena.deinit();
    const parsed_val = json_out.parseStrictValueBorrowed(parse_arena.allocator(), body) catch |err| {
        return handlers_ops.jsonParseErrorResponse(self, err);
    };
    if (parsed_val != .object) return self.makeJsonError(400, "invalid_json", false, "");
    const o = parsed_val.object;
    json_out.checkAllowedKeys(o, &.{ "shards", "replicas", "fields", "analyzers", "references", "default_ttl_ms" }) catch {
        return self.makeJsonError(400, "unknown_field", false, "");
    };

    var shards: u32 = 1;
    if (o.get("shards")) |sv| {
        shards = json_out.jsonToUnsigned(u32, sv) catch return self.makeJsonError(400, "invalid_shards", false, "");
        if (shards == 0 or shards > wire.collection.max_collection_shards) {
            return self.makeJsonError(400, "invalid_shards", false, "");
        }
    }
    var replicas: u32 = 0;
    if (o.get("replicas")) |rv| {
        replicas = json_out.jsonToUnsigned(u32, rv) catch return self.makeJsonError(400, "invalid_replicas", false, "");
        if (replicas == 0 or replicas > 64) {
            return self.makeJsonError(400, "invalid_replicas", false, "");
        }
    }

    const schema_json = try writeJsonSubObject(self.allocator, o, &.{ "shards", "replicas" });
    defer self.allocator.free(schema_json);

    const uclient = principal.upstream_client;
    const domain = self.resolveDomainForClient(uclient) catch return self.makeJsonError(503, "client_not_ready", false, "");

    var req: ?*sdk.Request = sdk.Request.createCollection(
        uclient.environment(),
        .{
            .domain = domain,
            .kind = kind,
            .shards = shards,
            .replicas = replicas,
            .schema_json = schema_json,
        },
        uclient.defaultInputLimit(),
    ) catch |err| return self.makeJsonError(handlers_ops.clientErrorStatus(err), @errorName(err), false, "");
    defer if (req) |r| r.release();

    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| {
        return self.makeJsonError(503, @errorName(err), false, "");
    };
    switch (comp) {
        .result => |res| {
            if (res.value() == .collection) {
                defer res.release();
                var out: std.Io.Writer.Allocating = .init(self.allocator);
                errdefer out.deinit();
                try json_out.writeCollectionInfo(&out.writer, res.value().collection);
                return .{
                    .status = 201,
                    .body = try out.toOwnedSlice(),
                };
            }
            return handlers_ops.encodeCompletion(self, .{ .result = res }, null, false, domain, uclient);
        },
        .transport => return handlers_ops.encodeCompletion(self, comp, null, false, domain, uclient),
    }
}

pub fn handleUpdateCollection(
    self: *Gateway,
    kind: []const u8,
    ph: ParsedHeaders,
    body: []const u8,
    principal: sec.Principal,
    obs: sdk.trace.Context,
) !HttpResponse {
    if (ph.query.len != 0) return self.makeJsonError(400, "unexpected_query_param", false, "");
    if (body.len == 0) return self.makeJsonError(400, "missing_body", false, "");

    var parse_arena = std.heap.ArenaAllocator.init(self.allocator);
    defer parse_arena.deinit();
    const parsed_val = json_out.parseStrictValueBorrowed(parse_arena.allocator(), body) catch |err| {
        return handlers_ops.jsonParseErrorResponse(self, err);
    };
    if (parsed_val != .object) return self.makeJsonError(400, "invalid_json", false, "");
    const o = parsed_val.object;
    json_out.checkAllowedKeys(o, &.{ "id", "fields", "analyzers", "references", "default_ttl_ms", "rules" }) catch {
        return self.makeJsonError(400, "unknown_field", false, "");
    };

    const tid = admin_mod.resolveTaskId(self.io, o.get("id"), ph.idempotency_key) catch |err| {
        return self.makeJsonError(400, @errorName(err), false, "");
    };
    var id_hex_buf: [32]u8 = undefined;
    const id_hex = json_out.encodeHexBuf(&id_hex_buf, &tid.id);

    const schema_json = try writeJsonSubObject(self.allocator, o, &.{"id"});
    defer self.allocator.free(schema_json);

    const uclient = principal.upstream_client;
    const domain = self.resolveDomainForClient(uclient) catch return self.makeJsonError(503, "client_not_ready", false, "");

    var req: ?*sdk.Request = sdk.Request.updateCollectionSchema(
        uclient.environment(),
        .{
            .domain = domain,
            .id = tid.id,
            .kind = kind,
            .schema_json = schema_json,
        },
        uclient.defaultInputLimit(),
    ) catch |err| return self.makeJsonError(handlers_ops.clientErrorStatus(err), @errorName(err), false, "");
    defer if (req) |r| r.release();

    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| {
        return handlers_ops.makeOutcomeError(self, 503, @errorName(err), id_hex, true);
    };
    switch (comp) {
        .result => |res| {
            if (res.value() == .collection_update) {
                defer res.release();
                const ur = res.value().collection_update;
                if (!ur.found) return self.makeJsonError(404, "collection_not_found", false, "");
                const task = ur.task.?;
                var out: std.Io.Writer.Allocating = .init(self.allocator);
                errdefer out.deinit();
                try json_out.writeCollectionUpdate(&out.writer, ur);
                return .{
                    .status = json_out.httpStatusForSchemaDecision(task.decision),
                    .body = try out.toOwnedSlice(),
                };
            }
            return handlers_ops.encodeCompletion(self, .{ .result = res }, id_hex, false, domain, uclient);
        },
        .transport => return handlers_ops.encodeCompletion(self, comp, id_hex, false, domain, uclient),
    }
}

pub fn handleDropCollection(
    self: *Gateway,
    kind: []const u8,
    query: []const u8,
    principal: sec.Principal,
    obs: sdk.trace.Context,
) !HttpResponse {
    if (query.len != 0) return self.makeJsonError(400, "unexpected_query_param", false, "");
    const uclient = principal.upstream_client;
    const domain = self.resolveDomainForClient(uclient) catch return self.makeJsonError(503, "client_not_ready", false, "");

    var req: ?*sdk.Request = sdk.Request.dropCollection(
        uclient.environment(),
        .{ .domain = domain, .kind = kind },
        uclient.defaultInputLimit(),
    ) catch |err| return self.makeJsonError(handlers_ops.clientErrorStatus(err), @errorName(err), false, "");
    defer if (req) |r| r.release();

    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| {
        return self.makeJsonError(503, @errorName(err), false, "");
    };
    switch (comp) {
        .result => |res| {
            if (res.value() == .collection_drop) {
                defer res.release();
                const dr = res.value().collection_drop;
                if (!dr.found) return self.makeJsonError(404, "collection_not_found", false, "");
                var out: std.Io.Writer.Allocating = .init(self.allocator);
                errdefer out.deinit();
                try json_out.writeCollectionDrop(&out.writer, dr);
                return .{
                    .status = 200,
                    .body = try out.toOwnedSlice(),
                };
            }
            return handlers_ops.encodeCompletion(self, .{ .result = res }, null, false, domain, uclient);
        },
        .transport => return handlers_ops.encodeCompletion(self, comp, null, false, domain, uclient),
    }
}

pub fn handleAnalyze(
    self: *Gateway,
    query: []const u8,
    body: []const u8,
    principal: sec.Principal,
    obs: sdk.trace.Context,
) !HttpResponse {
    if (query.len != 0) return self.makeJsonError(400, "unexpected_query_param", false, "");
    if (body.len == 0) return self.makeJsonError(400, "missing_body", false, "");

    var parse_arena = std.heap.ArenaAllocator.init(self.allocator);
    defer parse_arena.deinit();
    const parsed_val = json_out.parseStrictValueBorrowed(parse_arena.allocator(), body) catch |err| {
        return handlers_ops.jsonParseErrorResponse(self, err);
    };
    if (parsed_val != .object) return self.makeJsonError(400, "invalid_json", false, "");
    const o = parsed_val.object;
    json_out.checkAllowedKeys(o, &.{ "text", "kind", "field", "analyzer", "query" }) catch {
        return self.makeJsonError(400, "unknown_field", false, "");
    };

    const tv = o.get("text") orelse return self.makeJsonError(400, "missing_text", false, "");
    if (tv != .string) return self.makeJsonError(400, "invalid_text", false, "");

    var kind: ?[]const u8 = null;
    if (o.get("kind")) |kv| {
        if (kv != .null) {
            if (kv != .string) return self.makeJsonError(400, "invalid_kind", false, "");
            kind = kv.string;
            if (!principal.allows(.read, kv.string)) return self.makeJsonError(403, "forbidden", false, "");
        }
    }
    var field: ?[]const u8 = null;
    if (o.get("field")) |fv| {
        if (fv != .null) {
            if (fv != .string) return self.makeJsonError(400, "invalid_field", false, "");
            field = fv.string;
        }
    }
    var use_query_analyzer = false;
    if (o.get("query")) |qv| {
        if (qv != .bool) return self.makeJsonError(400, "invalid_query_flag", false, "");
        use_query_analyzer = qv.bool;
    }

    var analyzer_owned: ?[]u8 = null;
    defer if (analyzer_owned) |ao| self.allocator.free(ao);
    var analyzer: ?[]const u8 = null;
    if (o.get("analyzer")) |av| {
        switch (av) {
            .null => {},
            .string => |s| analyzer = s,
            .object => {
                var aout: std.Io.Writer.Allocating = .init(self.allocator);
                errdefer aout.deinit();
                try std.json.Stringify.value(av, .{}, &aout.writer);
                analyzer_owned = try aout.toOwnedSlice();
                analyzer = analyzer_owned.?;
            },
            else => return self.makeJsonError(400, "invalid_analyzer", false, ""),
        }
    }

    const uclient = principal.upstream_client;
    const domain = self.resolveDomainForClient(uclient) catch return self.makeJsonError(503, "client_not_ready", false, "");

    var req: ?*sdk.Request = sdk.Request.analyzeText(
        uclient.environment(),
        .{
            .domain = domain,
            .text = tv.string,
            .kind = kind,
            .field = field,
            .analyzer = analyzer,
            .use_query_analyzer = use_query_analyzer,
        },
        uclient.defaultInputLimit(),
    ) catch |err| return self.makeJsonError(handlers_ops.clientErrorStatus(err), @errorName(err), false, "");
    defer if (req) |r| r.release();

    const comp = uclient.callSyncCompletion(&req, Gateway.sdkCallOptsFor(uclient, obs, principal)) catch |err| {
        return self.makeJsonError(503, @errorName(err), false, "");
    };
    switch (comp) {
        .result => |res| {
            if (res.value() == .analyze) {
                defer res.release();
                const ar = res.value().analyze;
                var out: std.Io.Writer.Allocating = .init(self.allocator);
                errdefer out.deinit();
                try json_out.writeAnalyzeResult(&out.writer, ar);
                return .{
                    .status = 200,
                    .body = try out.toOwnedSlice(),
                };
            }
            return handlers_ops.encodeCompletion(self, .{ .result = res }, null, false, domain, uclient);
        },
        .transport => return handlers_ops.encodeCompletion(self, comp, null, false, domain, uclient),
    }
}
