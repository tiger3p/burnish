//! Prepared immutable call input. The application may retain a reference for
//! reobservation; submit transfers one handle and never changes its identity.
const std = @import("std");
const envs = @import("../runtime/environment.zig");
const wire = @import("../protocol/client/root.zig");
pub const Descriptor = struct { method: wire.types.Method, identity: ?[]const u8, original_digest: ?[32]u8, required_features: u64 = 0 };
pub const Request = opaque {
    const Data = struct {
        environment: ?envs.Lease,
        references: std.atomic.Value(usize) = .init(1),
        method: wire.types.Method,
        input: []u8,
        identity: ?[]u8,
        original_digest: ?[32]u8,
        required_features: u64 = 0,
    };
    fn data(self: *const Request) *Data {
        return @ptrCast(@alignCast(@constCast(self)));
    }

    fn encodeMeasured(
        environment: *envs.Environment,
        method: wire.types.Method,
        required_features: u64,
        input_limit: ?usize,
        verify_len: bool,
        ctx: anytype,
        comptime writeFn: fn (@TypeOf(ctx), *wire.bytes.Writer) anyerror!void,
    ) !*Request {
        var measured = wire.bytes.Writer{};
        try writeFn(ctx, &measured);
        if (input_limit) |limit| {
            if (measured.offset > limit) return error.InputTooLarge;
        }
        var lease: ?envs.Lease = try environment.retain();
        errdefer envs.Lease.release(&lease);
        const a = lease.?.allocator();
        const owner = try a.create(Data);
        errdefer a.destroy(owner);
        const payload = try a.alloc(u8, measured.offset);
        errdefer a.free(payload);
        var writer = wire.bytes.Writer{ .bytes = payload };
        try writeFn(ctx, &writer);
        if (verify_len and writer.offset != payload.len) return error.InputChanged;
        owner.* = .{
            .environment = lease,
            .method = method,
            .input = payload,
            .identity = null,
            .original_digest = null,
            .required_features = required_features,
        };
        return @ptrCast(owner);
    }

    fn encodeMethodInput(
        environment: *envs.Environment,
        method: wire.types.Method,
        input: anytype,
        input_limit: usize,
        required_features: u64,
    ) !*Request {
        const Ctx = struct { inp: @TypeOf(input), m: wire.types.Method };
        return encodeMeasured(environment, method, required_features, input_limit, false, Ctx{ .inp = input, .m = method }, struct {
            fn write(c: Ctx, w: *wire.bytes.Writer) !void {
                try c.inp.write(w, c.m);
            }
        }.write);
    }

    fn encodeDirectInput(
        environment: *envs.Environment,
        method: wire.types.Method,
        input: anytype,
        input_limit: usize,
        required_features: u64,
        verify_len: bool,
    ) !*Request {
        return encodeMeasured(environment, method, required_features, input_limit, verify_len, input, struct {
            fn write(inp: @TypeOf(input), w: *wire.bytes.Writer) !void {
                try inp.write(w);
            }
        }.write);
    }

    pub fn mutation(environment: *envs.Environment, header: wire.types.MutationHeader, identity: []const u8, body: ?*const wire.values.Value, input_limit: usize, limits: wire.values.Limits) !*Request {
        if (identity.len == 0) return error.MissingRequestIdentity;
        const a = environment.allocator;
        const body_bytes: ?usize = if (body) |value| try wire.values.encodedSize(a, value, limits) else null;
        var prefix = wire.bytes.Writer{};
        try wire.methods.writeMutationPrefix(&prefix, header, body_bytes);
        const length = try std.math.add(usize, prefix.offset, body_bytes orelse 0);
        if (length > input_limit or identity.len > input_limit - length) return error.InputTooLarge;
        var lease: ?envs.Lease = try environment.retain();
        errdefer envs.Lease.release(&lease);
        const owner = try a.create(Data);
        errdefer a.destroy(owner);
        const key = try a.dupe(u8, identity);
        errdefer a.free(key);
        const input = try a.alloc(u8, length);
        errdefer a.free(input);
        var writer = wire.bytes.Writer{ .bytes = input };
        try wire.methods.writeMutationPrefix(&writer, header, body_bytes);
        if (body) |value| try wire.values.write(a, &writer, value, limits);
        if (writer.offset != length) return error.InputChanged;
        const digest = try @import("../protocol/client/digest.zig").compute(a, header, body);
        owner.* = .{ .environment = lease, .method = .mutate, .input = input, .identity = key, .original_digest = digest };
        return @ptrCast(owner);
    }
    pub fn schema(environment: *envs.Environment, method: wire.types.Method, input: wire.schema.Input, input_limit: usize) !*Request {
        return encodeMethodInput(environment, method, input, input_limit, wire.negotiation.Features.schema);
    }
    pub fn membership(environment: *envs.Environment, method: wire.types.Method, input: wire.membership.Input, input_limit: usize) !*Request {
        return encodeMethodInput(environment, method, input, input_limit, wire.negotiation.Features.membership);
    }
    pub fn handoff(environment: *envs.Environment, method: wire.types.Method, input: wire.owner.Input, input_limit: usize) !*Request {
        return encodeMethodInput(environment, method, input, input_limit, wire.negotiation.Features.owner);
    }
    pub fn layout(environment: *envs.Environment, method: wire.types.Method, input: wire.layout.Input, input_limit: usize) !*Request {
        return encodeMethodInput(environment, method, input, input_limit, wire.negotiation.Features.layout);
    }
    pub fn backup(environment: *envs.Environment, method: wire.types.Method, input: wire.backup.BackupInput, input_limit: usize) !*Request {
        return encodeMethodInput(environment, method, input, input_limit, wire.negotiation.Features.backup);
    }
    pub fn verifyBackup(environment: *envs.Environment, input: wire.backup.VerifyInput, input_limit: usize) !*Request {
        return encodeDirectInput(environment, .verify_backup, input, input_limit, wire.negotiation.Features.backup, false);
    }
    pub fn restore(environment: *envs.Environment, method: wire.types.Method, input: wire.backup.RestoreInput, input_limit: usize) !*Request {
        return encodeMethodInput(environment, method, input, input_limit, wire.negotiation.Features.backup);
    }
    pub fn byQuery(environment: *envs.Environment, method: wire.types.Method, input: wire.lifecycle.ByQueryInput, input_limit: usize) !*Request {
        return encodeMethodInput(environment, method, input, input_limit, wire.negotiation.Features.lifecycle);
    }
    pub fn rotateEncryptionKey(environment: *envs.Environment, input: wire.lifecycle.RotateKeyInput, input_limit: usize) !*Request {
        return encodeDirectInput(environment, .rotate_encryption_key, input, input_limit, wire.negotiation.Features.lifecycle, false);
    }
    pub fn createCollection(environment: *envs.Environment, input: wire.collection.CreateInput, input_limit: usize) !*Request {
        return encodeDirectInput(environment, .create_collection, input, input_limit, wire.negotiation.Features.collections, false);
    }
    pub fn listCollections(environment: *envs.Environment, input: wire.collection.ListInput, input_limit: usize) !*Request {
        return encodeDirectInput(environment, .list_collections, input, input_limit, wire.negotiation.Features.collections, false);
    }
    pub fn getCollection(environment: *envs.Environment, input: wire.collection.GetInput, input_limit: usize) !*Request {
        return encodeDirectInput(environment, .get_collection, input, input_limit, wire.negotiation.Features.collections, false);
    }
    pub fn updateCollectionSchema(environment: *envs.Environment, input: wire.collection.UpdateInput, input_limit: usize) !*Request {
        return encodeDirectInput(environment, .update_collection_schema, input, input_limit, wire.negotiation.Features.collections, false);
    }
    pub fn dropCollection(environment: *envs.Environment, input: wire.collection.DropInput, input_limit: usize) !*Request {
        return encodeDirectInput(environment, .drop_collection, input, input_limit, wire.negotiation.Features.collections, false);
    }
    pub fn analyzeText(environment: *envs.Environment, input: wire.collection.AnalyzeInput, input_limit: usize) !*Request {
        return encodeDirectInput(environment, .analyze_text, input, input_limit, wire.negotiation.Features.collections, false);
    }
    pub fn iamAuthenticate(environment: *envs.Environment, input: wire.iam.AuthInput, input_limit: usize) !*Request {
        return encodeDirectInput(environment, .iam_authenticate, input, input_limit, wire.negotiation.Features.iam, false);
    }
    pub fn iamWhoami(environment: *envs.Environment, input: wire.iam.DomainInput, input_limit: usize) !*Request {
        return encodeDirectInput(environment, .iam_whoami, input, input_limit, wire.negotiation.Features.iam, false);
    }
    pub fn iamListRoles(environment: *envs.Environment, input: wire.iam.DomainInput, input_limit: usize) !*Request {
        return encodeDirectInput(environment, .iam_list_roles, input, input_limit, wire.negotiation.Features.iam, false);
    }
    pub fn iamPutRole(environment: *envs.Environment, input: wire.iam.PutRoleInput, input_limit: usize) !*Request {
        return encodeDirectInput(environment, .iam_put_role, input, input_limit, wire.negotiation.Features.iam, false);
    }
    pub fn iamDeleteRole(environment: *envs.Environment, input: wire.iam.DeleteNameInput, input_limit: usize) !*Request {
        return encodeDirectInput(environment, .iam_delete_role, input, input_limit, wire.negotiation.Features.iam, false);
    }
    pub fn iamListUsers(environment: *envs.Environment, input: wire.iam.DomainInput, input_limit: usize) !*Request {
        return encodeDirectInput(environment, .iam_list_users, input, input_limit, wire.negotiation.Features.iam, false);
    }
    pub fn iamPutUser(environment: *envs.Environment, input: wire.iam.PutUserInput, input_limit: usize) !*Request {
        return encodeDirectInput(environment, .iam_put_user, input, input_limit, wire.negotiation.Features.iam, false);
    }
    pub fn iamDeleteUser(environment: *envs.Environment, input: wire.iam.DeleteNameInput, input_limit: usize) !*Request {
        return encodeDirectInput(environment, .iam_delete_user, input, input_limit, wire.negotiation.Features.iam, false);
    }
    pub fn iamListApiKeys(environment: *envs.Environment, input: wire.iam.DomainInput, input_limit: usize) !*Request {
        return encodeDirectInput(environment, .iam_list_api_keys, input, input_limit, wire.negotiation.Features.iam, false);
    }
    pub fn iamCreateApiKey(environment: *envs.Environment, input: wire.iam.CreateApiKeyInput, input_limit: usize) !*Request {
        return encodeDirectInput(environment, .iam_create_api_key, input, input_limit, wire.negotiation.Features.iam, false);
    }
    pub fn iamRevokeApiKey(environment: *envs.Environment, input: wire.iam.DeleteNameInput, input_limit: usize) !*Request {
        return encodeDirectInput(environment, .iam_revoke_api_key, input, input_limit, wire.negotiation.Features.iam, false);
    }
    pub fn adminClusterOverview(environment: *envs.Environment, input: wire.admin_obs.DomainInput, input_limit: usize) !*Request {
        return encodeDirectInput(environment, .admin_cluster_overview, input, input_limit, wire.negotiation.Features.admin_obs, false);
    }
    pub fn adminListJobs(environment: *envs.Environment, input: wire.admin_obs.DomainInput, input_limit: usize) !*Request {
        return encodeDirectInput(environment, .admin_list_jobs, input, input_limit, wire.negotiation.Features.admin_obs, false);
    }
    pub fn adminListBackups(environment: *envs.Environment, input: wire.admin_obs.ListBackupsInput, input_limit: usize) !*Request {
        return encodeDirectInput(environment, .admin_list_backups, input, input_limit, wire.negotiation.Features.admin_obs, false);
    }
    pub fn adminReadLogs(environment: *envs.Environment, input: wire.admin_obs.ReadLogsInput, input_limit: usize) !*Request {
        return encodeDirectInput(environment, .admin_read_logs, input, input_limit, wire.negotiation.Features.admin_obs, false);
    }
    pub fn nextPage(environment: *envs.Environment, input: wire.types.PageRequest) !*Request {
        return page(environment, .next_page, input);
    }
    pub fn closePage(environment: *envs.Environment, cursor: []const u8) !*Request {
        return page(environment, .close_page, .{ .cursor = cursor, .sequence = 0, .size = 0 });
    }
    fn page(environment: *envs.Environment, method: wire.types.Method, input: wire.types.PageRequest) !*Request {
        const req = try encodeMeasured(environment, method, wire.negotiation.Features.pages, null, false, input, struct {
            fn write(inp: wire.types.PageRequest, w: *wire.bytes.Writer) !void {
                try wire.methods.writePage(w, inp);
            }
        }.write);
        errdefer req.release();
        _ = try wire.methods.readPage(req.bytes(), method == .close_page);
        return req;
    }
    pub fn search(environment: *envs.Environment, input: wire.types.Search, input_limit: usize) !*Request {
        var query_features: u64 = valueFeatures(input.analytics) | if (input.query == .plan) planFeatures(input.query.plan) else 0;
        for (input.relations.stages) |stage| {
            if (stage.query) |query| query_features |= planFeatures(query);
            query_features |= valueFeatures(stage.values);
        }
        if (input.window) |window| for (window.branches) |branch| {
            if (branch.source == .lexical) query_features |= planFeatures(branch.source.lexical);
        };
        if (input.window) |window| if (window.rerank.len != 0) {
            query_features |= wire.negotiation.Features.model_rerank;
        };
        const inspect_features: u64 = if (input.source != null or input.highlight != null or input.explain)
            wire.negotiation.Features.search_inspect
        else
            0;
        const required_features = inspect_features |
            (if (input.window != null) wire.negotiation.Features.candidate_window else @as(u64, 0)) |
            (if (input.page != null) wire.negotiation.Features.pages else @as(u64, 0)) |
            (if (input.analytics.usesSlots() or !input.relations.empty()) wire.negotiation.Features.relation_values else @as(u64, 0)) |
            query_features |
            (if (input.query == .plan) wire.negotiation.Features.lexical_graph else @as(u64, 0)) |
            (if (!input.analytics.empty()) wire.negotiation.Features.typed_values else @as(u64, 0)) |
            (if (input.vector != null) wire.negotiation.Features.exact_vector else @as(u64, 0));
        return encodeMeasured(environment, .search, required_features, input_limit, true, input, struct {
            fn write(inp: wire.types.Search, w: *wire.bytes.Writer) !void {
                try wire.methods.writeSearch(w, inp);
            }
        }.write);
    }
    pub fn getEntity(environment: *envs.Environment, input: wire.types.GetEntity, input_limit: usize) !*Request {
        return encodeMeasured(environment, .get_entity, wire.negotiation.Features.entity_get, input_limit, true, input, struct {
            fn write(inp: wire.types.GetEntity, w: *wire.bytes.Writer) !void {
                try wire.methods.writeGetEntity(w, inp);
            }
        }.write);
    }
    pub const MutationInput = @import("ingest_page.zig").MutationInput;
    /// Array convenience uses the same bounded, owned prepared encoder as streaming.
    pub fn appendIngest(environment: *envs.Environment, header: wire.ingestion.AppendHeader, items: []const MutationInput, input_limit: usize, limits: wire.values.Limits) !*Request {
        if (items.len == 0) return error.EmptyInputPage;
        const prepared = try @import("ingest_page.zig").IngestPage.create(environment, input_limit, limits);
        defer prepared.destroy();
        for (items) |item| if (!try prepared.append(item)) return error.InputTooLarge;
        return fromIngestPage(prepared, header);
    }
    /// Captures a complete input copy. Page reuse/destruction never alters the
    /// Request or a retained retry; the actual header comes from the last receipt.
    pub fn fromIngestPage(prepared: *const @import("ingest_page.zig").IngestPage, header: wire.ingestion.AppendHeader) !*Request {
        var prefix = wire.bytes.Writer{};
        try wire.ingestion.writeAppendPrefix(&prefix, header, prepared.count());
        const length = try std.math.add(usize, prefix.offset, prepared.bytes().len);
        if (length > prepared.inputLimit()) return error.InputTooLarge;
        var lease: ?envs.Lease = try prepared.environment().retain();
        errdefer envs.Lease.release(&lease);
        const a = lease.?.allocator();
        const owner = try a.create(Data);
        errdefer a.destroy(owner);
        const payload = try a.alloc(u8, length);
        errdefer a.free(payload);
        var writer = wire.bytes.Writer{ .bytes = payload };
        try wire.ingestion.writeAppendPrefix(&writer, header, prepared.count());
        try writer.put(prepared.bytes());
        owner.* = .{ .environment = lease, .method = .append_ingest, .input = payload, .identity = null, .original_digest = null };
        return @ptrCast(owner);
    }
    pub fn ingest(environment: *envs.Environment, input: wire.ingestion.Input, input_limit: usize) !*Request {
        return encodeDirectInput(environment, input.method(), input, input_limit, 0, true);
    }
    pub fn routes(environment: *envs.Environment, known_revision: ?[32]u8) !*Request {
        var lease: ?envs.Lease = try environment.retain();
        errdefer envs.Lease.release(&lease);
        const a = lease.?.allocator();
        const owner = try a.create(Data);
        errdefer a.destroy(owner);
        const payload = try a.dupe(u8, &(known_revision orelse @as([32]u8, @splat(0))));
        owner.* = .{ .environment = lease, .method = .get_routes, .input = payload, .identity = null, .original_digest = null };
        return @ptrCast(owner);
    }
    pub fn lookup(environment: *envs.Environment, original: *const Request, mutation_input_limit: usize) !*Request {
        const prior = original.data();
        if (prior.method != .mutate) return error.ExpectedMutationRequest;
        if (prior.input.len > mutation_input_limit) return error.InputTooLarge;
        const digest = prior.original_digest.?;
        const length = try std.math.add(usize, prior.input.len, digest.len);
        var lease: ?envs.Lease = try environment.retain();
        errdefer envs.Lease.release(&lease);
        const a = lease.?.allocator();
        const owner = try a.create(Data);
        errdefer a.destroy(owner);
        const identity = try a.dupe(u8, prior.identity.?);
        errdefer a.free(identity);
        const payload = try a.alloc(u8, length);
        errdefer a.free(payload);
        @memcpy(payload[0..prior.input.len], prior.input);
        @memcpy(payload[prior.input.len..], &digest);
        owner.* = .{ .environment = lease, .method = .lookup_request, .input = payload, .identity = identity, .original_digest = digest };
        return @ptrCast(owner);
    }
    pub fn retain(self: *const Request) !*Request {
        const owner = self.data();
        var n = owner.references.load(.acquire);
        while (true) {
            if (n == 0 or n == std.math.maxInt(usize)) return error.ReferenceOverflow;
            if (owner.references.cmpxchgWeak(n, n + 1, .acq_rel, .acquire)) |actual| n = actual else return @constCast(self);
        }
    }
    pub fn release(self: *Request) void {
        const owner = self.data();
        if (owner.references.fetchSub(1, .acq_rel) != 1) return;
        var lease = owner.environment;
        const a = lease.?.allocator();
        if (owner.identity) |id| a.free(id);
        if (owner.method == .iam_authenticate or owner.method == .iam_put_user) {
            std.crypto.secureZero(u8, owner.input);
        }
        a.free(owner.input);
        a.destroy(owner);
        envs.Lease.release(&lease);
    }
    pub fn bytes(self: *const Request) []const u8 {
        return self.data().input;
    }
    pub fn descriptor(self: *const Request) Descriptor {
        const d = self.data();
        return .{ .method = d.method, .identity = d.identity, .original_digest = d.original_digest, .required_features = d.required_features };
    }
    pub fn allocationEnvironment(self: *const Request) *envs.Environment {
        return self.data().environment.?.environment;
    }
    pub fn heapBytes(self: *const Request) !usize {
        const d = self.data();
        return std.math.add(usize, @sizeOf(Data), try std.math.add(usize, d.input.len, if (d.identity) |id| id.len else 0));
    }
};

fn planFeatures(plan: wire.types.QueryPlan) u64 {
    var features: u64 = wire.negotiation.Features.lexical_graph;
    if (plan.similarity.provider != null or plan.similarity.k1 != 1.2 or plan.similarity.b != 0.75) features |= wire.negotiation.Features.lexical_similarity;
    for (plan.nodes) |node| switch (node) {
        .match_all, .match_none, .term, .phrase, .boolean, .boost, .constant_score, .exists, .disjunction_max, .analyzed_match, .analyzed_phrase, .multi_match, .query_string, .terms, .blended_terms => {},
        .expansion => features |= wire.negotiation.Features.global_rewrite,
        .positions, .numeric_range, .ip_range, .point_range, .i64_point_range, .u64_point_range, .geo_box, .geo_distance, .geo_polygons, .geo_shape, .json_path, .json_nested, .range => features |= wire.negotiation.Features.native_predicates,
        .relation_ref, .membership_slot => features |= wire.negotiation.Features.relation_values,
    };
    return features;
}

fn valueFeatures(plan: wire.types.search_values.Plan) u64 {
    const scoring: u64 = if (plan.scoring != null) wire.negotiation.Features.computed_score else 0;
    for (plan.fields) |field| if (field.json != null or field.spatial != null) return scoring | wire.negotiation.Features.native_predicates;
    for (plan.expressions) |expression| if (expression == .unary) return scoring | wire.negotiation.Features.native_predicates;
    return scoring;
}

test "search capability requirements preserve scoring with native expressions" {
    const scoring = wire.types.search_values.Scoring{ .expressions = &.{.base_score}, .result = 0 };
    try std.testing.expectEqual(wire.negotiation.Features.computed_score, valueFeatures(.{ .scoring = scoring }));
    try std.testing.expectEqual(wire.negotiation.Features.computed_score | wire.negotiation.Features.native_predicates, valueFeatures(.{ .scoring = scoring, .expressions = &.{ .{ .constant = .{ .kind = .integer, .value = .{ .signed = 1 } } }, .{ .unary = .{ .input = 0, .op = .abs } } } }));

    // Exhaustive `planFeatures` preserves `native_predicates` for `.range` and `relation_values` for `.relation_ref`.
    const range_nodes = [_]wire.types.QueryNode{.{ .range = .{ .field = "price", .lower = .{ .value = .{ .signed = 10 }, .inclusive = true } } }};
    try std.testing.expectEqual(
        wire.negotiation.Features.lexical_graph | wire.negotiation.Features.native_predicates,
        planFeatures(.{ .nodes = &range_nodes, .root = 0 }),
    );
    const rel_nodes = [_]wire.types.QueryNode{.{ .relation_ref = 0 }};
    try std.testing.expectEqual(
        wire.negotiation.Features.lexical_graph | wire.negotiation.Features.relation_values,
        planFeatures(.{ .nodes = &rel_nodes, .root = 0 }),
    );
}
