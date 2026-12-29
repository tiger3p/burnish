//! SDK result owner. Raw network storage is taken, shrunk, decoded and retained
//! independently of the Call; a small result does not pin the original request.
const std = @import("std");
const envs = @import("../runtime/environment.zig");
const wire = @import("../protocol/client/root.zig");
const requests = @import("request.zig");
pub const Body = struct { memory: []u8, used: usize };
pub const Failure = struct { status: wire.types.Status, code: wire.types.Code, detail: ?[]const u8, outcome_unknown: bool, moved: ?wire.routing.Target = null };
pub const Value = union(enum) { admin_cluster: wire.admin_obs.ClusterOverviewResult, admin_jobs: wire.admin_obs.JobListResult, admin_backups: wire.admin_obs.BackupListResult, admin_logs: wire.admin_obs.LogListResult, iam_auth: wire.iam.AuthResult, iam_principal: wire.iam.PrincipalInfo, iam_roles: wire.iam.RoleListResult, iam_role: wire.iam.RoleView, iam_users: wire.iam.UserListResult, iam_user: wire.iam.UserView, iam_api_keys: wire.iam.ApiKeyListResult, iam_api_key_created: wire.iam.CreateApiKeyResult, iam_deleted: wire.iam.DeleteResult, collection: wire.collection.CollectionInfo, collections: wire.collection.ListResult, collection_get: wire.collection.GetResult, collection_update: wire.collection.UpdateResult, collection_drop: wire.collection.DropResult, analyze: wire.collection.AnalyzeResult, by_query: wire.lifecycle.ByQueryResult, rotate_key: wire.lifecycle.RotateKeyResult, backup: wire.backup.BackupResult, verify_backup: wire.backup.VerifyResult, restore: wire.backup.RestoreResult, owner: wire.owner.Result, layout: wire.layout.Result, membership: wire.membership.Result, schema: wire.schema.Result, page_closed, ingest: wire.ingestion.Progress, mutation: wire.types.MutationResult, entity: wire.types.GetEntityResult, search: wire.types.SearchResult, lookup: wire.types.LookupResult, routes: wire.routing.Projection, failure: Failure };
pub const Result = opaque {
    const Data = struct {
        environment: ?envs.Lease,
        references: std.atomic.Value(usize) = .init(1),
        storage: std.heap.ArenaAllocator,
        body: ?[]u8,
        descriptor: requests.Descriptor,
        domain: [16]u8,
        ending_bytes: []const u8,
        value: Value,
    };
    fn data(self: *const Result) *Data {
        return @ptrCast(@alignCast(@constCast(self)));
    }
    /// Consumes body even on failure. The caller's environment is alive during
    /// this call; no pointer from the supplied End/request is retained.
    pub fn createTakeBody(environment: *envs.Environment, request_descriptor: requests.Descriptor, domain: [16]u8, end_bytes: []const u8, handle: *?Body) !*Result {
        const incoming = handle.*;
        handle.* = null;
        const a = environment.allocator;
        const is_secret_result = request_descriptor.method == .iam_create_api_key;
        var memory: ?[]u8 = if (incoming) |body| body.memory else null;
        errdefer if (memory) |bytes| {
            if (is_secret_result) std.crypto.secureZero(u8, bytes);
            a.free(bytes);
        };
        if (incoming) |body| {
            if (body.used > body.memory.len) return error.InvalidResultLength;
            if (body.used == 0) {
                if (is_secret_result) std.crypto.secureZero(u8, body.memory);
                a.free(body.memory);
                memory = null;
            } else if (is_secret_result and body.used != body.memory.len) {
                const shrunk = try a.dupe(u8, body.memory[0..body.used]);
                std.crypto.secureZero(u8, body.memory[0..body.used]);
                a.free(body.memory);
                memory = shrunk;
            } else memory = try a.realloc(body.memory, body.used);
        }
        var lease: ?envs.Lease = try environment.retain();
        errdefer envs.Lease.release(&lease);
        const d = try a.create(Data);
        errdefer a.destroy(d);
        d.* = .{ .environment = lease, .storage = .init(a), .body = memory, .descriptor = request_descriptor, .domain = domain, .ending_bytes = undefined, .value = undefined };
        errdefer d.storage.deinit();
        const scratch = d.storage.allocator();
        const end_owned = try scratch.dupe(u8, end_bytes);
        d.ending_bytes = end_owned;
        const ending = try wire.negotiation.End.read(end_owned, domain);
        if (request_descriptor.identity) |id| {
            d.descriptor.identity = try scratch.dupe(u8, id);
            if (ending.identity) |returned| if (!std.mem.eql(u8, id, returned)) return error.OutcomeBindingMismatch;
        }
        const terminal = ending.status == .applied or ending.status == .rejected;
        if (terminal and request_descriptor.original_digest != null) {
            const digest = ending.original_digest orelse return error.MissingOutcomeDigest;
            if (!std.mem.eql(u8, &digest, &request_descriptor.original_digest.?)) return error.OutcomeBindingMismatch;
        }
        if (ending.status == .observation_failed or ending.status == .not_accepted) {
            const moved = if (ending.code == .moved) try wire.methods.readTarget(ending.metadata orelse return error.MissingRoute) else null;
            d.value = .{ .failure = .{ .status = ending.status, .code = ending.code, .detail = ending.detail, .outcome_unknown = ending.status == .observation_failed and (request_descriptor.method.mayChange() or request_descriptor.method == .lookup_request), .moved = moved } };
        } else switch (request_descriptor.method) {
            .mutate, .lookup_request => {
                const metadata = ending.metadata orelse return error.MissingOutcomeMetadata;
                if (request_descriptor.method == .lookup_request and ending.status == .observed and ending.code == .ok and metadata.len == 1 and metadata[0] == 0) {
                    d.value = .{ .lookup = .unresolved };
                    return @ptrCast(d);
                }
                const mutation: wire.types.MutationResult = switch (ending.status) {
                    .applied => .{ .applied = .{ .entity = try wire.methods.readEntityMetadata(metadata), .version = ending.version.? } },
                    .rejected => blk: {
                        if (metadata.len != 1 or ending.code != .condition_failed or ending.version != null) return error.InvalidOutcome;
                        break :blk .{ .rejected = std.enums.fromInt(wire.types.Rejection, metadata[0]) orelse return error.InvalidOutcome };
                    },
                    else => return error.InvalidOutcome,
                };
                d.value = if (request_descriptor.method == .lookup_request) .{ .lookup = .{ .terminal = mutation } } else .{ .mutation = mutation };
            },
            .begin_ingest, .append_ingest, .seal_ingest, .get_ingest, .cancel_ingest => {
                if (ending.status != .observed or ending.code != .ok) return error.InvalidIngestResult;
                d.value = .{ .ingest = try wire.ingestion.Progress.read(scratch, memory orelse return error.MissingIngestResult) };
            },
            .begin_schema, .get_schema, .cancel_schema => {
                if (ending.status != .observed or ending.code != .ok) return error.InvalidSchemaResult;
                d.value = .{ .schema = try wire.schema.Result.read(memory orelse return error.MissingSchemaResult) };
            },
            .begin_owner, .get_owner => {
                if (ending.status != .observed or ending.code != .ok) return error.InvalidOwnerResult;
                d.value = .{ .owner = try wire.owner.Result.read(memory orelse return error.MissingOwnerResult) };
            },
            .begin_layout, .get_layout, .cancel_layout => {
                if (ending.status != .observed or ending.code != .ok) return error.InvalidLayoutResult;
                d.value = .{ .layout = try wire.layout.Result.read(memory orelse return error.MissingLayoutResult) };
            },
            .begin_membership, .get_membership => {
                if (ending.status != .observed or ending.code != .ok) return error.InvalidMembershipResult;
                d.value = .{ .membership = try wire.membership.Result.read(memory orelse return error.MissingMembershipResult) };
            },
            .get_routes => {
                if (ending.status != .observed or ending.code != .ok) return error.InvalidOutcome;
                d.value = .{ .routes = try wire.routing.Projection.read(scratch, memory orelse return error.MissingRoutes) };
            },
            .close_page => {
                if (ending.status != .observed or ending.code != .ok) return error.InvalidOutcome;
                d.value = .page_closed;
            },
            .search, .next_page => {
                if (ending.status != .observed or ending.code != .ok) return error.InvalidSearchResult;
                d.value = .{ .search = try wire.methods.readSearchResult(scratch, memory orelse return error.MissingSearchResult) };
            },
            .get_entity => {
                if (ending.status != .observed or ending.code != .ok) return error.InvalidOutcome;
                d.value = .{ .entity = try wire.methods.readGetEntityResult(scratch, memory orelse return error.MissingEntityResult) };
            },
            .begin_backup, .get_backup => {
                if (ending.status != .observed or ending.code != .ok) return error.InvalidBackupResult;
                d.value = .{ .backup = try wire.backup.BackupResult.read(scratch, memory orelse return error.MissingBackupResult) };
            },
            .verify_backup => {
                if (ending.status != .observed or ending.code != .ok) return error.InvalidBackupResult;
                d.value = .{ .verify_backup = try wire.backup.VerifyResult.read(scratch, memory orelse return error.MissingBackupResult) };
            },
            .begin_restore, .get_restore => {
                if (ending.status != .observed or ending.code != .ok) return error.InvalidRestoreResult;
                d.value = .{ .restore = try wire.backup.RestoreResult.read(scratch, memory orelse return error.MissingRestoreResult) };
            },
            .begin_delete_by_query, .begin_update_by_query, .get_by_query, .cancel_by_query => {
                if (ending.status != .observed or ending.code != .ok) return error.InvalidByQueryResult;
                d.value = .{ .by_query = try wire.lifecycle.ByQueryResult.read(scratch, memory orelse return error.MissingByQueryResult, domain) };
            },
            .rotate_encryption_key => {
                if (ending.status != .observed or ending.code != .ok) return error.InvalidLifecycleResult;
                d.value = .{ .rotate_key = try wire.lifecycle.RotateKeyResult.read(scratch, memory orelse return error.MissingLifecycleResult) };
            },
            .create_collection => {
                if (ending.status != .observed or ending.code != .ok) return error.InvalidCollectionResult;
                d.value = .{ .collection = try wire.collection.CollectionInfo.read(scratch, memory orelse return error.MissingCollectionResult) };
            },
            .list_collections => {
                if (ending.status != .observed or ending.code != .ok) return error.InvalidCollectionResult;
                d.value = .{ .collections = try wire.collection.ListResult.read(scratch, memory orelse return error.MissingCollectionResult) };
            },
            .get_collection => {
                if (ending.status != .observed or ending.code != .ok) return error.InvalidCollectionResult;
                d.value = .{ .collection_get = try wire.collection.GetResult.read(scratch, memory orelse return error.MissingCollectionResult) };
            },
            .update_collection_schema => {
                if (ending.status != .observed or ending.code != .ok) return error.InvalidCollectionResult;
                d.value = .{ .collection_update = try wire.collection.UpdateResult.read(scratch, memory orelse return error.MissingCollectionResult) };
            },
            .drop_collection => {
                if (ending.status != .observed or ending.code != .ok) return error.InvalidCollectionResult;
                d.value = .{ .collection_drop = try wire.collection.DropResult.read(memory orelse return error.MissingCollectionResult) };
            },
            .analyze_text => {
                if (ending.status != .observed or ending.code != .ok) return error.InvalidAnalyzeResult;
                d.value = .{ .analyze = try wire.collection.AnalyzeResult.read(scratch, memory orelse return error.MissingAnalyzeResult) };
            },
            .iam_authenticate => {
                if (ending.status != .observed or ending.code != .ok) return error.InvalidIamResult;
                d.value = .{ .iam_auth = try wire.iam.AuthResult.read(scratch, memory orelse return error.MissingIamResult) };
            },
            .iam_whoami => {
                if (ending.status != .observed or ending.code != .ok) return error.InvalidIamResult;
                d.value = .{ .iam_principal = try wire.iam.PrincipalInfo.readFull(scratch, memory orelse return error.MissingIamResult) };
            },
            .iam_list_roles => {
                if (ending.status != .observed or ending.code != .ok) return error.InvalidIamResult;
                d.value = .{ .iam_roles = try wire.iam.RoleListResult.read(scratch, memory orelse return error.MissingIamResult) };
            },
            .iam_put_role => {
                if (ending.status != .observed or ending.code != .ok) return error.InvalidIamResult;
                d.value = .{ .iam_role = try wire.iam.RoleView.readFull(scratch, memory orelse return error.MissingIamResult) };
            },
            .iam_delete_role, .iam_delete_user, .iam_revoke_api_key => {
                if (ending.status != .observed or ending.code != .ok) return error.InvalidIamResult;
                d.value = .{ .iam_deleted = try wire.iam.DeleteResult.read(scratch, memory orelse return error.MissingIamResult) };
            },
            .iam_list_users => {
                if (ending.status != .observed or ending.code != .ok) return error.InvalidIamResult;
                d.value = .{ .iam_users = try wire.iam.UserListResult.read(scratch, memory orelse return error.MissingIamResult) };
            },
            .iam_put_user => {
                if (ending.status != .observed or ending.code != .ok) return error.InvalidIamResult;
                d.value = .{ .iam_user = try wire.iam.UserView.readFull(scratch, memory orelse return error.MissingIamResult) };
            },
            .iam_list_api_keys => {
                if (ending.status != .observed or ending.code != .ok) return error.InvalidIamResult;
                d.value = .{ .iam_api_keys = try wire.iam.ApiKeyListResult.read(scratch, memory orelse return error.MissingIamResult) };
            },
            .iam_create_api_key => {
                if (ending.status != .observed or ending.code != .ok) return error.InvalidIamResult;
                d.value = .{ .iam_api_key_created = try wire.iam.CreateApiKeyResult.read(scratch, memory orelse return error.MissingIamResult) };
            },
            .admin_cluster_overview => {
                if (ending.status != .observed or ending.code != .ok) return error.InvalidAdminObsResult;
                d.value = .{ .admin_cluster = try wire.admin_obs.ClusterOverviewResult.read(scratch, memory orelse return error.MissingAdminObsResult) };
            },
            .admin_list_jobs => {
                if (ending.status != .observed or ending.code != .ok) return error.InvalidAdminObsResult;
                d.value = .{ .admin_jobs = try wire.admin_obs.JobListResult.read(scratch, memory orelse return error.MissingAdminObsResult) };
            },
            .admin_list_backups => {
                if (ending.status != .observed or ending.code != .ok) return error.InvalidAdminObsResult;
                d.value = .{ .admin_backups = try wire.admin_obs.BackupListResult.read(scratch, memory orelse return error.MissingAdminObsResult) };
            },
            .admin_read_logs => {
                if (ending.status != .observed or ending.code != .ok) return error.InvalidAdminObsResult;
                d.value = .{ .admin_logs = try wire.admin_obs.LogListResult.read(scratch, memory orelse return error.MissingAdminObsResult) };
            },
        }
        return @ptrCast(d);
    }
    pub fn value(self: *const Result) Value {
        return self.data().value;
    }
    pub fn descriptor(self: *const Result) requests.Descriptor {
        return self.data().descriptor;
    }
    /// Explicitly moves a copy into the application's independently bounded
    /// environment. Retaining a result is cheaper when Client lifetime permits.
    pub fn clone(self: *const Result, environment: *envs.Environment) !*Result {
        const d = self.data();
        var body: ?Body = if (d.body) |bytes| .{ .memory = try environment.allocator.dupe(u8, bytes), .used = bytes.len } else null;
        return createTakeBody(environment, d.descriptor, d.domain, d.ending_bytes, &body);
    }
    pub fn retain(self: *const Result) !*Result {
        const d = self.data();
        var n = d.references.load(.acquire);
        while (true) {
            if (n == 0 or n == std.math.maxInt(usize)) return error.ReferenceOverflow;
            if (d.references.cmpxchgWeak(n, n + 1, .acq_rel, .acquire)) |actual| n = actual else return @constCast(self);
        }
    }
    pub fn release(self: *Result) void {
        const d = self.data();
        if (d.references.fetchSub(1, .acq_rel) != 1) return;
        var lease = d.environment;
        const a = lease.?.allocator();
        if (d.value == .iam_api_key_created) {
            if (d.body) |bytes| std.crypto.secureZero(u8, bytes);
            std.crypto.secureZero(u8, @constCast(d.value.iam_api_key_created.secret));
        }
        if (d.body) |bytes| a.free(bytes);
        d.storage.deinit();
        a.destroy(d);
        envs.Lease.release(&lease);
    }
};
