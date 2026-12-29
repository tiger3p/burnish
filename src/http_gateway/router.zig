//! Single-pass table-driven HTTP route resolution, method/body validation, and
//! RBAC authorization for `burnish-http` (`ZS-315`).
//!
//! Eliminates the former duplicate `precheckRoute` vs `dispatch` path/method/RBAC
//! switches and duplicate `percentDecode` / `admin.matchRoute` calls.
//! Strictly depends ONLY on `std`, `burnish_client`, and local `http_gateway` modules.
const std = @import("std");
const A = std.mem.Allocator;
const sdk = @import("sdk_client.zig").sdk;
const wire = sdk.protocol;
const sec = @import("security.zig");
const admin_mod = @import("admin.zig");
const http_parse = @import("http_parse.zig");

pub const RouteError = struct {
    status: u16,
    code_name: []const u8,
    is_head: bool = false,
    extra_headers: []const u8 = "",
};

pub const EntityTarget = struct {
    kind: []u8,
    raw_key: []const u8,
};

pub const EntityMutateTarget = struct {
    op: wire.types.Operation,
    kind: []u8,
    raw_key: []const u8,
};

pub const ResolvedRoute = union(enum) {
    playground: void,
    console_static: void,
    openapi: void,
    cluster_metrics: void,
    admin_cluster: void,
    admin_jobs: void,
    admin_backups: void,
    admin_logs_audit: void,
    admin_logs_slow: void,
    livez: void,
    readyz: void,
    healthz: void,
    metrics: void,
    status: void,
    routes: void,
    collections_list: void,
    collection_get: []u8,
    collection_create: []u8,
    collection_update: []u8,
    collection_drop: []u8,
    collection_bulk: []u8,
    analyze: void,
    auth_login: void,
    auth_logout: void,
    auth_me: void,
    security_roles_list: void,
    security_role_put: []u8,
    security_role_delete: []u8,
    security_users_list: void,
    security_user_put: []u8,
    security_user_delete: []u8,
    security_api_keys_list: void,
    security_api_keys_create: void,
    security_api_key_revoke: []u8,
    search: void,
    page_next: void,
    page_close: void,
    bulk: void,
    ingest_begin: void,
    ingest_append: void,
    ingest_seal: void,
    ingest_cancel: void,
    ingest_get: []const u8,
    by_query_delete: void,
    by_query_update: void,
    by_query_get: []const u8,
    by_query_cancel: []const u8,
    admin: admin_mod.ParsedAdminRoute,
    entity_get: EntityTarget,
    entity_mutate: EntityMutateTarget,

    pub fn deinit(self: ResolvedRoute, a: A) void {
        switch (self) {
            .collection_get => |k| a.free(k),
            .collection_create => |k| a.free(k),
            .collection_update => |k| a.free(k),
            .collection_drop => |k| a.free(k),
            .collection_bulk => |k| a.free(k),
            .security_role_put => |k| a.free(k),
            .security_role_delete => |k| a.free(k),
            .security_user_put => |k| a.free(k),
            .security_user_delete => |k| a.free(k),
            .security_api_key_revoke => |k| a.free(k),
            .entity_get => |t| a.free(t.kind),
            .entity_mutate => |t| a.free(t.kind),
            else => {},
        }
    }
};

pub const Resolution = union(enum) {
    route: ResolvedRoute,
    reject: RouteError,
};

pub fn isProbePath(path: []const u8) bool {
    return std.mem.eql(u8, path, "/healthz") or
        std.mem.eql(u8, path, "/livez") or
        std.mem.eql(u8, path, "/readyz");
}

pub fn isConsoleRoutePath(path: []const u8) bool {
    if (path.len == 0 or path[0] != '/') return false;
    if (isProbePath(path)) return false;
    if (std.mem.eql(u8, path, "/metrics") or std.mem.eql(u8, path, "/openapi.json")) return false;
    if (std.mem.eql(u8, path, "/v1") or std.mem.startsWith(u8, path, "/v1/")) return false;
    return true;
}

pub fn isPublicUnauthenticatedRoute(enable_playground: bool, has_console_dir: bool, ph: http_parse.ParsedHeaders) bool {
    if (std.mem.eql(u8, ph.method, "POST") and
        (std.mem.eql(u8, ph.path, "/v1/auth/login") or std.mem.eql(u8, ph.path, "/v1/auth/logout")))
    {
        return true;
    }
    const is_get_or_head = std.mem.eql(u8, ph.method, "GET") or std.mem.eql(u8, ph.method, "HEAD");
    if (!is_get_or_head) return false;
    if (isProbePath(ph.path) or std.mem.eql(u8, ph.path, "/openapi.json")) return true;
    if (has_console_dir and isConsoleRoutePath(ph.path)) return true;
    if (enable_playground and (std.mem.eql(u8, ph.path, "/") or std.mem.eql(u8, ph.path, "/playground"))) {
        return true;
    }
    return false;
}

const StaticAuth = enum {
    public,
    any_authenticated,
    admin,
    admin_if_auth,
    read,
    read_or_write,
    write_or_delete,
    read_and_write,
    read_and_delete,
};

const StaticMethods = enum {
    get_head,
    post,
};

const StaticKind = enum {
    playground,
    openapi,
    cluster_metrics,
    admin_cluster,
    admin_jobs,
    admin_backups,
    admin_logs_audit,
    admin_logs_slow,
    livez,
    readyz,
    healthz,
    metrics,
    status,
    routes,
    collections_list,
    analyze,
    auth_login,
    auth_logout,
    auth_me,
    search,
    page_next,
    page_close,
    bulk,
    ingest_begin,
    ingest_append,
    ingest_seal,
    ingest_cancel,
    by_query_delete,
    by_query_update,
};

const StaticEntry = struct {
    path: []const u8,
    methods: StaticMethods,
    auth: StaticAuth,
    kind: StaticKind,
    requires_playground: bool = false,
};

const static_routes = [_]StaticEntry{
    .{ .path = "/", .methods = .get_head, .auth = .public, .kind = .playground, .requires_playground = true },
    .{ .path = "/playground", .methods = .get_head, .auth = .public, .kind = .playground, .requires_playground = true },
    .{ .path = "/openapi.json", .methods = .get_head, .auth = .public, .kind = .openapi },
    .{ .path = "/livez", .methods = .get_head, .auth = .public, .kind = .livez },
    .{ .path = "/readyz", .methods = .get_head, .auth = .public, .kind = .readyz },
    .{ .path = "/healthz", .methods = .get_head, .auth = .public, .kind = .healthz },
    .{ .path = "/v1/cluster/metrics", .methods = .get_head, .auth = .admin_if_auth, .kind = .cluster_metrics },
    .{ .path = "/v1/admin/cluster", .methods = .get_head, .auth = .admin, .kind = .admin_cluster },
    .{ .path = "/v1/admin/jobs", .methods = .get_head, .auth = .admin, .kind = .admin_jobs },
    .{ .path = "/v1/admin/backups", .methods = .get_head, .auth = .admin, .kind = .admin_backups },
    .{ .path = "/v1/admin/logs/audit", .methods = .get_head, .auth = .admin, .kind = .admin_logs_audit },
    .{ .path = "/v1/admin/logs/slow", .methods = .get_head, .auth = .admin, .kind = .admin_logs_slow },
    .{ .path = "/metrics", .methods = .get_head, .auth = .read, .kind = .metrics },
    .{ .path = "/v1/status", .methods = .get_head, .auth = .read_or_write, .kind = .status },
    .{ .path = "/v1/routes", .methods = .get_head, .auth = .read_or_write, .kind = .routes },
    .{ .path = "/v1/collections", .methods = .get_head, .auth = .read, .kind = .collections_list },
    .{ .path = "/v1/analyze", .methods = .post, .auth = .read, .kind = .analyze },
    .{ .path = "/v1/auth/login", .methods = .post, .auth = .public, .kind = .auth_login },
    .{ .path = "/v1/auth/logout", .methods = .post, .auth = .public, .kind = .auth_logout },
    .{ .path = "/v1/auth/me", .methods = .get_head, .auth = .any_authenticated, .kind = .auth_me },
    .{ .path = "/v1/search", .methods = .post, .auth = .read, .kind = .search },
    .{ .path = "/v1/pages/next", .methods = .post, .auth = .read, .kind = .page_next },
    .{ .path = "/v1/pages/close", .methods = .post, .auth = .read, .kind = .page_close },
    .{ .path = "/v1/bulk", .methods = .post, .auth = .write_or_delete, .kind = .bulk },
    .{ .path = "/v1/ingest/begin", .methods = .post, .auth = .write_or_delete, .kind = .ingest_begin },
    .{ .path = "/v1/ingest/append", .methods = .post, .auth = .write_or_delete, .kind = .ingest_append },
    .{ .path = "/v1/ingest/seal", .methods = .post, .auth = .write_or_delete, .kind = .ingest_seal },
    .{ .path = "/v1/ingest/cancel", .methods = .post, .auth = .write_or_delete, .kind = .ingest_cancel },
    .{ .path = "/v1/_delete_by_query", .methods = .post, .auth = .read_and_delete, .kind = .by_query_delete },
    .{ .path = "/v1/by_query/delete", .methods = .post, .auth = .read_and_delete, .kind = .by_query_delete },
    .{ .path = "/v1/_update_by_query", .methods = .post, .auth = .read_and_write, .kind = .by_query_update },
    .{ .path = "/v1/by_query/update", .methods = .post, .auth = .read_and_write, .kind = .by_query_update },
};

fn staticToResolved(kind: StaticKind) ResolvedRoute {
    return switch (kind) {
        .playground => .playground,
        .openapi => .openapi,
        .cluster_metrics => .cluster_metrics,
        .admin_cluster => .admin_cluster,
        .admin_jobs => .admin_jobs,
        .admin_backups => .admin_backups,
        .admin_logs_audit => .admin_logs_audit,
        .admin_logs_slow => .admin_logs_slow,
        .livez => .livez,
        .readyz => .readyz,
        .healthz => .healthz,
        .metrics => .metrics,
        .status => .status,
        .routes => .routes,
        .collections_list => .collections_list,
        .analyze => .analyze,
        .auth_login => .auth_login,
        .auth_logout => .auth_logout,
        .auth_me => .auth_me,
        .search => .search,
        .page_next => .page_next,
        .page_close => .page_close,
        .bulk => .bulk,
        .ingest_begin => .ingest_begin,
        .ingest_append => .ingest_append,
        .ingest_seal => .ingest_seal,
        .ingest_cancel => .ingest_cancel,
        .by_query_delete => .by_query_delete,
        .by_query_update => .by_query_update,
    };
}

fn allowsStaticAuth(auth: StaticAuth, auth_enabled: bool, principal: sec.Principal) bool {
    return switch (auth) {
        .public, .any_authenticated => true,
        .admin => principal.allows(.admin, null),
        .admin_if_auth => !auth_enabled or principal.allows(.admin, null),
        .read => principal.allowsAction(.read),
        .read_or_write => principal.allowsAction(.read) or principal.allowsAction(.write) or principal.allowsAction(.delete),
        .write_or_delete => principal.allowsAction(.write) or principal.allowsAction(.delete),
        .read_and_write => principal.allowsAction(.read) and principal.allowsAction(.write),
        .read_and_delete => principal.allowsAction(.read) and principal.allowsAction(.delete),
    };
}

/// Resolves `ph` to a validated, authorized `ResolvedRoute` in a single pass
/// BEFORE emitting `100 Continue` or reading the request body.
pub fn resolveAndAuthorize(
    a: A,
    ph: http_parse.ParsedHeaders,
    principal: sec.Principal,
    enable_playground: bool,
    has_console_dir: bool,
    auth_enabled: bool,
) !Resolution {
    const is_get = std.mem.eql(u8, ph.method, "GET");
    const is_head = std.mem.eql(u8, ph.method, "HEAD");
    const is_post = std.mem.eql(u8, ph.method, "POST");
    const is_put = std.mem.eql(u8, ph.method, "PUT");
    const is_patch = std.mem.eql(u8, ph.method, "PATCH");
    const is_delete = std.mem.eql(u8, ph.method, "DELETE");

    // 1. Static comptime route table (must run before `/v1/ingest/` and `/v1/by_query/` prefixes).
    for (static_routes) |entry| {
        if (entry.requires_playground and (has_console_dir or !enable_playground)) continue;
        if (!std.mem.eql(u8, ph.path, entry.path)) continue;
        switch (entry.methods) {
            .get_head => {
                if (!is_get and !is_head) {
                    return .{ .reject = .{ .status = 405, .code_name = "method_not_allowed", .is_head = false, .extra_headers = "Allow: GET, HEAD\r\n" } };
                }
                if (ph.content_length != 0) {
                    return .{ .reject = .{ .status = 400, .code_name = "get_must_not_have_body", .is_head = is_head } };
                }
                if (!allowsStaticAuth(entry.auth, auth_enabled, principal)) {
                    return .{ .reject = .{ .status = 403, .code_name = "forbidden", .is_head = is_head } };
                }
            },
            .post => {
                if (!is_post) {
                    return .{ .reject = .{ .status = 405, .code_name = "method_not_allowed", .is_head = is_head, .extra_headers = "Allow: POST\r\n" } };
                }
                if (!allowsStaticAuth(entry.auth, auth_enabled, principal)) {
                    return .{ .reject = .{ .status = 403, .code_name = "forbidden", .is_head = false } };
                }
            },
        }
        return .{ .route = staticToResolved(entry.kind) };
    }

    // 2. Prefix `/v1/admin/`
    if (std.mem.startsWith(u8, ph.path, "/v1/admin/")) {
        const matched = admin_mod.matchRoute(ph.path) orelse {
            return .{ .reject = .{ .status = 404, .code_name = "not_found", .is_head = is_head } };
        };
        switch (matched) {
            .begin, .cancel_post, .verify_backup, .rotate_encryption => {
                if (!is_post) {
                    return .{ .reject = .{ .status = 405, .code_name = "method_not_allowed", .is_head = is_head, .extra_headers = "Allow: POST\r\n" } };
                }
            },
            .by_id => |bid| {
                const cancellable = (bid.resource == .schema or bid.resource == .layout);
                if (!is_get and !is_head and !(cancellable and is_delete)) {
                    return .{ .reject = .{
                        .status = 405,
                        .code_name = "method_not_allowed",
                        .is_head = is_head,
                        .extra_headers = if (cancellable) "Allow: GET, HEAD, DELETE\r\n" else "Allow: GET, HEAD\r\n",
                    } };
                }
                if ((is_get or is_head) and ph.content_length != 0) {
                    return .{ .reject = .{ .status = 400, .code_name = "get_must_not_have_body", .is_head = is_head } };
                }
                if (is_delete and ph.content_length != 0) {
                    return .{ .reject = .{ .status = 400, .code_name = "delete_must_not_have_body", .is_head = false } };
                }
            },
        }
        if (!principal.allows(.admin, null)) {
            return .{ .reject = .{ .status = 403, .code_name = "forbidden", .is_head = is_head } };
        }
        return .{ .route = .{ .admin = matched } };
    }

    // 3. Prefix `/v1/ingest/{id}`
    if (std.mem.startsWith(u8, ph.path, "/v1/ingest/")) {
        if (!is_get and !is_head) {
            return .{ .reject = .{ .status = 405, .code_name = "method_not_allowed", .is_head = false, .extra_headers = "Allow: GET, HEAD\r\n" } };
        }
        if (ph.content_length != 0) {
            return .{ .reject = .{ .status = 400, .code_name = "get_must_not_have_body", .is_head = is_head } };
        }
        if (!principal.allowsAction(.write) and !principal.allowsAction(.delete)) {
            return .{ .reject = .{ .status = 403, .code_name = "forbidden", .is_head = is_head } };
        }
        return .{ .route = .{ .ingest_get = ph.path["/v1/ingest/".len..] } };
    }

    // 4. Prefix `/v1/_by_query/{id}` or `/v1/by_query/{id}`
    if (std.mem.startsWith(u8, ph.path, "/v1/_by_query/") or std.mem.startsWith(u8, ph.path, "/v1/by_query/")) {
        const prefix = if (std.mem.startsWith(u8, ph.path, "/v1/_by_query/")) "/v1/_by_query/" else "/v1/by_query/";
        const rest = ph.path[prefix.len..];
        if (rest.len == 0) {
            return .{ .reject = .{ .status = 404, .code_name = "not_found", .is_head = is_head } };
        }
        if (std.mem.indexOfScalar(u8, rest, '/')) |slash| {
            const raw_id = rest[0..slash];
            const action = rest[slash + 1 ..];
            if (std.mem.eql(u8, action, "_cancel") or std.mem.eql(u8, action, "cancel")) {
                if (!is_post) {
                    return .{ .reject = .{ .status = 405, .code_name = "method_not_allowed", .is_head = is_head, .extra_headers = "Allow: POST\r\n" } };
                }
                if (ph.content_length != 0) {
                    return .{ .reject = .{ .status = 400, .code_name = "cancel_must_not_have_body", .is_head = false } };
                }
                if (!principal.allowsAction(.read) or (!principal.allowsAction(.write) and !principal.allowsAction(.delete))) {
                    return .{ .reject = .{ .status = 403, .code_name = "forbidden", .is_head = false } };
                }
                return .{ .route = .{ .by_query_cancel = raw_id } };
            }
            return .{ .reject = .{ .status = 404, .code_name = "not_found", .is_head = is_head } };
        }
        if (is_delete) {
            if (ph.content_length != 0) {
                return .{ .reject = .{ .status = 400, .code_name = "delete_must_not_have_body", .is_head = false } };
            }
            if (!principal.allowsAction(.read) or (!principal.allowsAction(.write) and !principal.allowsAction(.delete))) {
                return .{ .reject = .{ .status = 403, .code_name = "forbidden", .is_head = false } };
            }
            return .{ .route = .{ .by_query_cancel = rest } };
        }
        if (!is_get and !is_head) {
            return .{ .reject = .{ .status = 405, .code_name = "method_not_allowed", .is_head = is_head, .extra_headers = "Allow: GET, HEAD, DELETE\r\n" } };
        }
        if (ph.content_length != 0) {
            return .{ .reject = .{ .status = 400, .code_name = "get_must_not_have_body", .is_head = is_head } };
        }
        if (!principal.allowsAction(.read)) {
            return .{ .reject = .{ .status = 403, .code_name = "forbidden", .is_head = is_head } };
        }
        return .{ .route = .{ .by_query_get = rest } };
    }

    // 4b. Prefix `/v1/collections/{kind}` and `/v1/collections/{kind}/_bulk`
    if (std.mem.startsWith(u8, ph.path, "/v1/collections/")) {
        const rest_col = ph.path["/v1/collections/".len..];
        if (std.mem.indexOfScalar(u8, rest_col, '/')) |slash| {
            const raw_kind = rest_col[0..slash];
            const sub = rest_col[slash + 1 ..];
            if (!std.mem.eql(u8, sub, "_bulk") or raw_kind.len == 0) {
                return .{ .reject = .{ .status = 400, .code_name = "invalid_collection_path", .is_head = is_head } };
            }
            if (!is_post) {
                return .{ .reject = .{ .status = 405, .code_name = "method_not_allowed", .is_head = is_head, .extra_headers = "Allow: POST\r\n" } };
            }
            const kind = http_parse.percentDecode(a, raw_kind) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return .{ .reject = .{ .status = 400, .code_name = "invalid_entity_kind", .is_head = false } },
            };
            errdefer a.free(kind);
            wire.collection.validateKind(kind) catch {
                a.free(kind);
                return .{ .reject = .{ .status = 400, .code_name = "invalid_entity_kind", .is_head = false } };
            };
            if (!principal.allows(.write, kind) and !principal.allows(.delete, kind)) {
                a.free(kind);
                return .{ .reject = .{ .status = 403, .code_name = "forbidden", .is_head = false } };
            }
            return .{ .route = .{ .collection_bulk = kind } };
        }
        if (!is_get and !is_head and !is_put and !is_patch and !is_delete) {
            return .{ .reject = .{ .status = 405, .code_name = "method_not_allowed", .is_head = is_head, .extra_headers = "Allow: GET, HEAD, PUT, PATCH, DELETE\r\n" } };
        }
        if ((is_get or is_head) and ph.content_length != 0) {
            return .{ .reject = .{ .status = 400, .code_name = "get_must_not_have_body", .is_head = is_head } };
        }
        if (is_delete and ph.content_length != 0) {
            return .{ .reject = .{ .status = 400, .code_name = "delete_must_not_have_body", .is_head = false } };
        }
        const raw_kind = rest_col;
        if (raw_kind.len == 0) {
            return .{ .reject = .{ .status = 400, .code_name = "invalid_collection_path", .is_head = is_head } };
        }
        const kind = http_parse.percentDecode(a, raw_kind) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .{ .reject = .{ .status = 400, .code_name = "invalid_entity_kind", .is_head = is_head } },
        };
        errdefer a.free(kind);
        wire.collection.validateKind(kind) catch {
            a.free(kind);
            return .{ .reject = .{ .status = 400, .code_name = "invalid_entity_kind", .is_head = is_head } };
        };
        if (is_get or is_head) {
            if (!principal.allows(.read, kind)) {
                a.free(kind);
                return .{ .reject = .{ .status = 403, .code_name = "forbidden", .is_head = is_head } };
            }
            return .{ .route = .{ .collection_get = kind } };
        }
        if (!principal.allows(.admin, null)) {
            a.free(kind);
            return .{ .reject = .{ .status = 403, .code_name = "forbidden", .is_head = false } };
        }
        if (is_put) return .{ .route = .{ .collection_create = kind } };
        if (is_patch) return .{ .route = .{ .collection_update = kind } };
        return .{ .route = .{ .collection_drop = kind } };
    }

    // 4c. Prefix `/v1/security/` (IAM Roles, Users, Scoped API Keys — `ZS-330`)
    if (std.mem.startsWith(u8, ph.path, "/v1/security/")) {
        const sub = ph.path["/v1/security/".len..];
        if (std.mem.eql(u8, sub, "roles")) {
            if (!is_get and !is_head) {
                return .{ .reject = .{ .status = 405, .code_name = "method_not_allowed", .is_head = false, .extra_headers = "Allow: GET, HEAD\r\n" } };
            }
            if (ph.content_length != 0) {
                return .{ .reject = .{ .status = 400, .code_name = "get_must_not_have_body", .is_head = is_head } };
            }
            if (!principal.allows(.admin, null)) {
                return .{ .reject = .{ .status = 403, .code_name = "forbidden", .is_head = is_head } };
            }
            return .{ .route = .security_roles_list };
        }
        if (std.mem.startsWith(u8, sub, "roles/")) {
            if (!is_put and !is_delete) {
                return .{ .reject = .{ .status = 405, .code_name = "method_not_allowed", .is_head = is_head, .extra_headers = "Allow: PUT, DELETE\r\n" } };
            }
            if (is_delete and ph.content_length != 0) {
                return .{ .reject = .{ .status = 400, .code_name = "delete_must_not_have_body", .is_head = false } };
            }
            const raw_name = sub["roles/".len..];
            if (raw_name.len == 0 or std.mem.indexOfScalar(u8, raw_name, '/') != null) {
                return .{ .reject = .{ .status = 400, .code_name = "invalid_role_name", .is_head = false } };
            }
            const name = http_parse.percentDecode(a, raw_name) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return .{ .reject = .{ .status = 400, .code_name = "invalid_role_name", .is_head = false } },
            };
            errdefer a.free(name);
            wire.iam.validateIdentifier(name) catch {
                a.free(name);
                return .{ .reject = .{ .status = 400, .code_name = "invalid_role_name", .is_head = false } };
            };
            if (!principal.allows(.admin, null)) {
                a.free(name);
                return .{ .reject = .{ .status = 403, .code_name = "forbidden", .is_head = false } };
            }
            return .{ .route = if (is_put) .{ .security_role_put = name } else .{ .security_role_delete = name } };
        }
        if (std.mem.eql(u8, sub, "users")) {
            if (!is_get and !is_head) {
                return .{ .reject = .{ .status = 405, .code_name = "method_not_allowed", .is_head = false, .extra_headers = "Allow: GET, HEAD\r\n" } };
            }
            if (ph.content_length != 0) {
                return .{ .reject = .{ .status = 400, .code_name = "get_must_not_have_body", .is_head = is_head } };
            }
            if (!principal.allows(.admin, null)) {
                return .{ .reject = .{ .status = 403, .code_name = "forbidden", .is_head = is_head } };
            }
            return .{ .route = .security_users_list };
        }
        if (std.mem.startsWith(u8, sub, "users/")) {
            if (!is_put and !is_delete) {
                return .{ .reject = .{ .status = 405, .code_name = "method_not_allowed", .is_head = is_head, .extra_headers = "Allow: PUT, DELETE\r\n" } };
            }
            if (is_delete and ph.content_length != 0) {
                return .{ .reject = .{ .status = 400, .code_name = "delete_must_not_have_body", .is_head = false } };
            }
            const raw_user = sub["users/".len..];
            if (raw_user.len == 0 or std.mem.indexOfScalar(u8, raw_user, '/') != null) {
                return .{ .reject = .{ .status = 400, .code_name = "invalid_username", .is_head = false } };
            }
            const uname = http_parse.percentDecode(a, raw_user) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return .{ .reject = .{ .status = 400, .code_name = "invalid_username", .is_head = false } },
            };
            errdefer a.free(uname);
            wire.iam.validateIdentifier(uname) catch {
                a.free(uname);
                return .{ .reject = .{ .status = 400, .code_name = "invalid_username", .is_head = false } };
            };
            if (!principal.allows(.admin, null)) {
                a.free(uname);
                return .{ .reject = .{ .status = 403, .code_name = "forbidden", .is_head = false } };
            }
            return .{ .route = if (is_put) .{ .security_user_put = uname } else .{ .security_user_delete = uname } };
        }
        if (std.mem.eql(u8, sub, "api-keys")) {
            if (is_get or is_head) {
                if (ph.content_length != 0) {
                    return .{ .reject = .{ .status = 400, .code_name = "get_must_not_have_body", .is_head = is_head } };
                }
                if (principal.shared_upstream and !principal.iam_delegated) {
                    return .{ .reject = .{ .status = 403, .code_name = "forbidden", .is_head = is_head } };
                }
                return .{ .route = .security_api_keys_list };
            }
            if (is_post) {
                if (principal.shared_upstream and !principal.iam_delegated) {
                    return .{ .reject = .{ .status = 403, .code_name = "forbidden", .is_head = false } };
                }
                return .{ .route = .security_api_keys_create };
            }
            return .{ .reject = .{ .status = 405, .code_name = "method_not_allowed", .is_head = false, .extra_headers = "Allow: GET, HEAD, POST\r\n" } };
        }
        if (std.mem.startsWith(u8, sub, "api-keys/")) {
            if (!is_delete) {
                return .{ .reject = .{ .status = 405, .code_name = "method_not_allowed", .is_head = is_head, .extra_headers = "Allow: DELETE\r\n" } };
            }
            if (ph.content_length != 0) {
                return .{ .reject = .{ .status = 400, .code_name = "delete_must_not_have_body", .is_head = false } };
            }
            if (principal.shared_upstream and !principal.iam_delegated) {
                return .{ .reject = .{ .status = 403, .code_name = "forbidden", .is_head = false } };
            }
            const raw_id = sub["api-keys/".len..];
            if (raw_id.len == 0 or std.mem.indexOfScalar(u8, raw_id, '/') != null) {
                return .{ .reject = .{ .status = 400, .code_name = "invalid_api_key_id", .is_head = false } };
            }
            const key_id = http_parse.percentDecode(a, raw_id) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return .{ .reject = .{ .status = 400, .code_name = "invalid_api_key_id", .is_head = false } },
            };
            errdefer a.free(key_id);
            wire.iam.validateIdentifier(key_id) catch {
                a.free(key_id);
                return .{ .reject = .{ .status = 400, .code_name = "invalid_api_key_id", .is_head = false } };
            };
            return .{ .route = .{ .security_api_key_revoke = key_id } };
        }
        return .{ .reject = .{ .status = 404, .code_name = "not_found", .is_head = is_head } };
    }

    // 5. Prefix `/v1/entities/{kind}/{key}` (decodes `kind` ONCE and checks kind-scoped RBAC).
    if (std.mem.startsWith(u8, ph.path, "/v1/entities/")) {
        if (!is_get and !is_head and !is_put and !is_patch and !is_delete) {
            return .{ .reject = .{ .status = 405, .code_name = "method_not_allowed", .is_head = is_head, .extra_headers = "Allow: GET, HEAD, PUT, PATCH, DELETE\r\n" } };
        }
        if ((is_get or is_head) and ph.content_length != 0) {
            return .{ .reject = .{ .status = 400, .code_name = "get_must_not_have_body", .is_head = is_head } };
        }
        if (is_delete and ph.content_length != 0) {
            return .{ .reject = .{ .status = 400, .code_name = "delete_must_not_have_body", .is_head = false } };
        }
        const rest = ph.path["/v1/entities/".len..];
        const slash = std.mem.indexOfScalar(u8, rest, '/') orelse {
            return .{ .reject = .{ .status = 400, .code_name = "invalid_entity_path", .is_head = is_head } };
        };
        const raw_kind = rest[0..slash];
        const raw_key = rest[slash + 1 ..];
        if (raw_kind.len == 0 or raw_key.len == 0 or std.mem.indexOfScalar(u8, raw_key, '/') != null) {
            return .{ .reject = .{ .status = 400, .code_name = "invalid_entity_path", .is_head = is_head } };
        }
        const kind = http_parse.percentDecode(a, raw_kind) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .{ .reject = .{ .status = 400, .code_name = "invalid_entity_kind", .is_head = is_head } },
        };
        errdefer a.free(kind);
        if (!std.unicode.utf8ValidateSlice(kind)) {
            a.free(kind);
            return .{ .reject = .{ .status = 400, .code_name = "invalid_entity_kind", .is_head = is_head } };
        }
        const req_action: sec.Action = if (is_get or is_head) .read else if (is_delete) .delete else .write;
        if (!principal.allows(req_action, kind)) {
            a.free(kind);
            return .{ .reject = .{ .status = 403, .code_name = "forbidden", .is_head = is_head } };
        }
        if (is_get or is_head) {
            return .{ .route = .{ .entity_get = .{ .kind = kind, .raw_key = raw_key } } };
        }
        const op: wire.types.Operation = if (is_put) .put else if (is_patch) .patch else .delete;
        return .{ .route = .{ .entity_mutate = .{ .op = op, .kind = kind, .raw_key = raw_key } } };
    }

    // 6. Confined static Admin Console SPA (`--console-dir`), strictly excluding `/v1/*`.
    if (has_console_dir and isConsoleRoutePath(ph.path)) {
        if (!is_get and !is_head) {
            return .{ .reject = .{ .status = 405, .code_name = "method_not_allowed", .is_head = false, .extra_headers = "Allow: GET, HEAD\r\n" } };
        }
        if (ph.content_length != 0) {
            return .{ .reject = .{ .status = 400, .code_name = "get_must_not_have_body", .is_head = is_head } };
        }
        return .{ .route = .console_static };
    }

    return .{ .reject = .{ .status = 404, .code_name = "not_found", .is_head = is_head } };
}

test "ZS-315 single-pass router resolves static/prefix routes, methods, and kind RBAC" {
    const a = std.testing.allocator;
    const dummy_client: *sdk.Client = @ptrFromInt(0x1000);
    const read_only = sec.Principal{
        .client_id = "reader",
        .permissions = .{ .read = true, .write = false, .admin = false },
        .kinds = &.{"article"},
        .upstream_client = dummy_client,
        .shared_upstream = true,
        .authenticated_token = true,
    };
    const full_admin = sec.Principal{
        .client_id = "admin",
        .permissions = .{ .read = true, .write = true, .admin = true },
        .kinds = null,
        .upstream_client = dummy_client,
        .shared_upstream = true,
        .authenticated_token = true,
    };

    const ph_get = try http_parse.parseHeaders("GET /v1/entities/article/k1 HTTP/1.1\r\nHost: localhost\r\n\r\n", 1024);
    const r1 = try resolveAndAuthorize(a, ph_get, read_only, false, false, true);
    try std.testing.expect(r1 == .route and r1.route == .entity_get);
    try std.testing.expectEqualStrings("article", r1.route.entity_get.kind);
    try std.testing.expectEqualStrings("k1", r1.route.entity_get.raw_key);
    r1.route.deinit(a);

    const ph_put = try http_parse.parseHeaders("PUT /v1/entities/article/k1 HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n", 1024);
    const r2 = try resolveAndAuthorize(a, ph_put, read_only, false, false, true);
    try std.testing.expect(r2 == .reject and r2.reject.status == 403);

    const ph_other = try http_parse.parseHeaders("GET /v1/entities/secret/k1 HTTP/1.1\r\nHost: localhost\r\n\r\n", 1024);
    const r3 = try resolveAndAuthorize(a, ph_other, read_only, false, false, true);
    try std.testing.expect(r3 == .reject and r3.reject.status == 403);

    const ph_admin = try http_parse.parseHeaders("GET /v1/admin/schema/0123456789abcdef0123456789abcdef HTTP/1.1\r\nHost: localhost\r\n\r\n", 1024);
    const r4 = try resolveAndAuthorize(a, ph_admin, full_admin, false, false, true);
    try std.testing.expect(r4 == .route and r4.route == .admin and r4.route.admin == .by_id);

    const ph_pg_off = try http_parse.parseHeaders("GET /playground HTTP/1.1\r\nHost: localhost\r\n\r\n", 1024);
    const r5 = try resolveAndAuthorize(a, ph_pg_off, full_admin, false, false, true);
    try std.testing.expect(r5 == .reject and r5.reject.status == 404);

    // Console SPA routes take precedence over playground and never swallow `/v1/*`.
    const ph_root = try http_parse.parseHeaders("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n", 1024);
    try std.testing.expect(isPublicUnauthenticatedRoute(true, true, ph_root));
    try std.testing.expect((try resolveAndAuthorize(a, ph_root, read_only, true, true, true)).route == .console_static);
    const ph_spa = try http_parse.parseHeaders("GET /collections HTTP/1.1\r\nHost: localhost\r\n\r\n", 1024);
    try std.testing.expect(isPublicUnauthenticatedRoute(false, true, ph_spa));
    try std.testing.expect((try resolveAndAuthorize(a, ph_spa, read_only, false, true, true)).route == .console_static);
    const ph_v1_miss = try http_parse.parseHeaders("GET /v1/nonexistent HTTP/1.1\r\nHost: localhost\r\n\r\n", 1024);
    try std.testing.expect(!isPublicUnauthenticatedRoute(false, true, ph_v1_miss));
    try std.testing.expectEqual(@as(u16, 404), (try resolveAndAuthorize(a, ph_v1_miss, read_only, false, true, true)).reject.status);
}

test "ZS-329 router resolves /v1/collections, /v1/collections/{kind}, and /v1/analyze with strict RBAC and method validation" {
    const a = std.testing.allocator;
    const dummy_client: *sdk.Client = @ptrFromInt(0x1000);
    const read_art = sec.Principal{
        .client_id = "reader",
        .permissions = .{ .read = true, .write = false, .admin = false },
        .kinds = &.{"article"},
        .upstream_client = dummy_client,
        .shared_upstream = true,
        .authenticated_token = true,
    };
    const full_admin = sec.Principal{
        .client_id = "admin",
        .permissions = .{ .read = true, .write = true, .admin = true },
        .kinds = null,
        .upstream_client = dummy_client,
        .shared_upstream = true,
        .authenticated_token = true,
    };

    // GET /v1/collections allowed for readers; POST rejected with 405.
    const ph_list = try http_parse.parseHeaders("GET /v1/collections HTTP/1.1\r\nHost: localhost\r\n\r\n", 1024);
    const r_list = try resolveAndAuthorize(a, ph_list, read_art, false, false, true);
    try std.testing.expect(r_list == .route and r_list.route == .collections_list);

    const ph_list_post = try http_parse.parseHeaders("POST /v1/collections HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n", 1024);
    const r_list_post = try resolveAndAuthorize(a, ph_list_post, full_admin, false, false, true);
    try std.testing.expect(r_list_post == .reject and r_list_post.reject.status == 405);

    // GET /v1/collections/{kind} checks kind read scope; PUT/PATCH/DELETE require admin.
    const ph_get_art = try http_parse.parseHeaders("GET /v1/collections/article HTTP/1.1\r\nHost: localhost\r\n\r\n", 1024);
    const r_get_art = try resolveAndAuthorize(a, ph_get_art, read_art, false, false, true);
    try std.testing.expect(r_get_art == .route and r_get_art.route == .collection_get);
    try std.testing.expectEqualStrings("article", r_get_art.route.collection_get);
    r_get_art.route.deinit(a);

    const ph_get_sec = try http_parse.parseHeaders("GET /v1/collections/secret HTTP/1.1\r\nHost: localhost\r\n\r\n", 1024);
    const r_get_sec = try resolveAndAuthorize(a, ph_get_sec, read_art, false, false, true);
    try std.testing.expect(r_get_sec == .reject and r_get_sec.reject.status == 403);

    const ph_put = try http_parse.parseHeaders("PUT /v1/collections/article HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n", 1024);
    try std.testing.expectEqual(@as(u16, 403), (try resolveAndAuthorize(a, ph_put, read_art, false, false, true)).reject.status);
    const r_put_ok = try resolveAndAuthorize(a, ph_put, full_admin, false, false, true);
    try std.testing.expect(r_put_ok == .route and r_put_ok.route == .collection_create);
    r_put_ok.route.deinit(a);

    const ph_patch = try http_parse.parseHeaders("PATCH /v1/collections/article HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n", 1024);
    try std.testing.expectEqual(@as(u16, 403), (try resolveAndAuthorize(a, ph_patch, read_art, false, false, true)).reject.status);
    const r_patch_ok = try resolveAndAuthorize(a, ph_patch, full_admin, false, false, true);
    try std.testing.expect(r_patch_ok == .route and r_patch_ok.route == .collection_update);
    r_patch_ok.route.deinit(a);

    const ph_del = try http_parse.parseHeaders("DELETE /v1/collections/article HTTP/1.1\r\nHost: localhost\r\n\r\n", 1024);
    try std.testing.expectEqual(@as(u16, 403), (try resolveAndAuthorize(a, ph_del, read_art, false, false, true)).reject.status);
    const r_del_ok = try resolveAndAuthorize(a, ph_del, full_admin, false, false, true);
    try std.testing.expect(r_del_ok == .route and r_del_ok.route == .collection_drop);
    r_del_ok.route.deinit(a);

    // Invalid kind (uppercase / underscore prefix) rejected with 400.
    const ph_bad = try http_parse.parseHeaders("PUT /v1/collections/_internal HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n", 1024);
    try std.testing.expectEqual(@as(u16, 400), (try resolveAndAuthorize(a, ph_bad, full_admin, false, false, true)).reject.status);

    // POST /v1/analyze requires read; GET rejected with 405.
    const ph_an = try http_parse.parseHeaders("POST /v1/analyze HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n", 1024);
    const r_an = try resolveAndAuthorize(a, ph_an, read_art, false, false, true);
    try std.testing.expect(r_an == .route and r_an.route == .analyze);

    const ph_an_get = try http_parse.parseHeaders("GET /v1/analyze HTTP/1.1\r\nHost: localhost\r\n\r\n", 1024);
    try std.testing.expectEqual(@as(u16, 405), (try resolveAndAuthorize(a, ph_an_get, read_art, false, false, true)).reject.status);
}

test "ZS-330 router resolves /v1/auth/* and /v1/security/* with strict methods and IAM delegation" {
    const a = std.testing.allocator;
    const dummy_client: *sdk.Client = @ptrFromInt(0x1000);
    const static_reader = sec.Principal{
        .client_id = "reader",
        .permissions = .{ .read = true, .write = false, .admin = false },
        .kinds = &.{"article"},
        .upstream_client = dummy_client,
        .shared_upstream = true,
        .authenticated_token = true,
    };
    const iam_user = sec.Principal{
        .client_id = "user:sec1",
        .permissions = .{ .read = true, .write = true, .admin = true },
        .kinds = null,
        .upstream_client = dummy_client,
        .shared_upstream = true,
        .authenticated_token = true,
        .iam_delegated = true,
    };

    const ph_login = try http_parse.parseHeaders("POST /v1/auth/login HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n", 1024);
    try std.testing.expect(isPublicUnauthenticatedRoute(false, false, ph_login));
    try std.testing.expect((try resolveAndAuthorize(a, ph_login, static_reader, false, false, true)).route == .auth_login);

    const ph_logout = try http_parse.parseHeaders("POST /v1/auth/logout HTTP/1.1\r\nHost: localhost\r\n\r\n", 1024);
    try std.testing.expect(isPublicUnauthenticatedRoute(false, false, ph_logout));
    try std.testing.expect((try resolveAndAuthorize(a, ph_logout, static_reader, false, false, true)).route == .auth_logout);

    const ph_me = try http_parse.parseHeaders("GET /v1/auth/me HTTP/1.1\r\nHost: localhost\r\n\r\n", 1024);
    try std.testing.expect(!isPublicUnauthenticatedRoute(false, false, ph_me));
    try std.testing.expect((try resolveAndAuthorize(a, ph_me, static_reader, false, false, true)).route == .auth_me);

    // Static reader cannot access /v1/security/roles or /v1/security/users.
    const ph_roles = try http_parse.parseHeaders("GET /v1/security/roles HTTP/1.1\r\nHost: localhost\r\n\r\n", 1024);
    try std.testing.expectEqual(@as(u16, 403), (try resolveAndAuthorize(a, ph_roles, static_reader, false, false, true)).reject.status);
    try std.testing.expect((try resolveAndAuthorize(a, ph_roles, iam_user, false, false, true)).route == .security_roles_list);

    const ph_put_role = try http_parse.parseHeaders("PUT /v1/security/roles/log_writer HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n", 1024);
    const r_role = try resolveAndAuthorize(a, ph_put_role, iam_user, false, false, true);
    try std.testing.expect(r_role == .route and r_role.route == .security_role_put);
    try std.testing.expectEqualStrings("log_writer", r_role.route.security_role_put);
    r_role.route.deinit(a);

    // Static shared-upstream reader MUST be denied `/v1/security/api-keys*` (no cluster identity to enforce subset),
    // while IAM-delegated users are routed to ClusterNode for authoritative ownership/subset checks.
    const ph_keys_list = try http_parse.parseHeaders("GET /v1/security/api-keys HTTP/1.1\r\nHost: localhost\r\n\r\n", 1024);
    try std.testing.expectEqual(@as(u16, 403), (try resolveAndAuthorize(a, ph_keys_list, static_reader, false, false, true)).reject.status);
    try std.testing.expect((try resolveAndAuthorize(a, ph_keys_list, iam_user, false, false, true)).route == .security_api_keys_list);

    const ph_keys_post = try http_parse.parseHeaders("POST /v1/security/api-keys HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n", 1024);
    try std.testing.expectEqual(@as(u16, 403), (try resolveAndAuthorize(a, ph_keys_post, static_reader, false, false, true)).reject.status);
    try std.testing.expect((try resolveAndAuthorize(a, ph_keys_post, iam_user, false, false, true)).route == .security_api_keys_create);

    const ph_keys_del = try http_parse.parseHeaders("DELETE /v1/security/api-keys/abcd1234 HTTP/1.1\r\nHost: localhost\r\n\r\n", 1024);
    try std.testing.expectEqual(@as(u16, 403), (try resolveAndAuthorize(a, ph_keys_del, static_reader, false, false, true)).reject.status);
    const r_kdel = try resolveAndAuthorize(a, ph_keys_del, iam_user, false, false, true);
    try std.testing.expect(r_kdel == .route and r_kdel.route == .security_api_key_revoke);
    try std.testing.expectEqualStrings("abcd1234", r_kdel.route.security_api_key_revoke);
    r_kdel.route.deinit(a);
}

test "ZS-338 router enforces separate delete RBAC and resolves /v1/collections/{kind}/_bulk" {
    const a = std.testing.allocator;
    const dummy_client: *sdk.Client = @ptrFromInt(0x1000);
    const write_no_del = sec.Principal{
        .client_id = "writer-no-del",
        .permissions = .{ .read = true, .write = true, .delete = false, .admin = false },
        .kinds = &.{"article"},
        .upstream_client = dummy_client,
        .shared_upstream = true,
        .authenticated_token = true,
    };
    const del_only = sec.Principal{
        .client_id = "del-only",
        .permissions = .{ .read = true, .write = false, .delete = true, .admin = false },
        .kinds = &.{"article"},
        .upstream_client = dummy_client,
        .shared_upstream = true,
        .authenticated_token = true,
    };

    // Entity DELETE requires `.delete` (write-only token blocked, delete-only token allowed).
    const ph_del = try http_parse.parseHeaders("DELETE /v1/entities/article/k1 HTTP/1.1\r\nHost: localhost\r\n\r\n", 1024);
    try std.testing.expectEqual(@as(u16, 403), (try resolveAndAuthorize(a, ph_del, write_no_del, false, false, true)).reject.status);
    const r_del = try resolveAndAuthorize(a, ph_del, del_only, false, false, true);
    try std.testing.expect(r_del == .route and r_del.route == .entity_mutate and r_del.route.entity_mutate.op == .delete);
    r_del.route.deinit(a);

    // Entity PUT requires `.write` (delete-only token blocked).
    const ph_put = try http_parse.parseHeaders("PUT /v1/entities/article/k1 HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n", 1024);
    try std.testing.expectEqual(@as(u16, 403), (try resolveAndAuthorize(a, ph_put, del_only, false, false, true)).reject.status);

    // `/v1/_delete_by_query` requires read + delete; `/v1/_update_by_query` requires read + write.
    const ph_dbq = try http_parse.parseHeaders("POST /v1/_delete_by_query HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n", 1024);
    try std.testing.expectEqual(@as(u16, 403), (try resolveAndAuthorize(a, ph_dbq, write_no_del, false, false, true)).reject.status);
    try std.testing.expect((try resolveAndAuthorize(a, ph_dbq, del_only, false, false, true)).route == .by_query_delete);

    const ph_ubq = try http_parse.parseHeaders("POST /v1/_update_by_query HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n", 1024);
    try std.testing.expectEqual(@as(u16, 403), (try resolveAndAuthorize(a, ph_ubq, del_only, false, false, true)).reject.status);
    try std.testing.expect((try resolveAndAuthorize(a, ph_ubq, write_no_del, false, false, true)).route == .by_query_update);

    // `/v1/collections/{kind}/_bulk` routes to `.collection_bulk` for POST (write or delete), 405 for GET.
    const ph_cbulk = try http_parse.parseHeaders("POST /v1/collections/article/_bulk HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-ndjson\r\nContent-Length: 2\r\n\r\n", 1024);
    try std.testing.expectEqualStrings("application/x-ndjson", ph_cbulk.content_type.?);
    const r_cb = try resolveAndAuthorize(a, ph_cbulk, del_only, false, false, true);
    try std.testing.expect(r_cb == .route and r_cb.route == .collection_bulk);
    try std.testing.expectEqualStrings("article", r_cb.route.collection_bulk);
    r_cb.route.deinit(a);

    const ph_cbulk_get = try http_parse.parseHeaders("GET /v1/collections/article/_bulk HTTP/1.1\r\nHost: localhost\r\n\r\n", 1024);
    try std.testing.expectEqual(@as(u16, 405), (try resolveAndAuthorize(a, ph_cbulk_get, del_only, false, false, true)).reject.status);

    // ZS-376: delete-only token (`read=true, write=false, delete=true`) MUST be allowed to
    // cancel its own `_delete_by_query` task via both `POST /v1/_by_query/{id}/_cancel` and `DELETE /v1/_by_query/{id}`,
    // while read-only token remains blocked (403).
    const read_only = sec.Principal{
        .client_id = "read-only",
        .permissions = .{ .read = true, .write = false, .delete = false, .admin = false },
        .kinds = &.{"article"},
        .upstream_client = dummy_client,
        .shared_upstream = true,
        .authenticated_token = true,
    };
    const ph_bq_cancel = try http_parse.parseHeaders("POST /v1/_by_query/0102030405060708090a0b0c0d0e0f10/_cancel HTTP/1.1\r\nHost: localhost\r\n\r\n", 1024);
    try std.testing.expect((try resolveAndAuthorize(a, ph_bq_cancel, del_only, false, false, true)).route == .by_query_cancel);
    try std.testing.expectEqual(@as(u16, 403), (try resolveAndAuthorize(a, ph_bq_cancel, read_only, false, false, true)).reject.status);

    const ph_bq_del = try http_parse.parseHeaders("DELETE /v1/_by_query/0102030405060708090a0b0c0d0e0f10 HTTP/1.1\r\nHost: localhost\r\n\r\n", 1024);
    try std.testing.expect((try resolveAndAuthorize(a, ph_bq_del, del_only, false, false, true)).route == .by_query_cancel);
    try std.testing.expectEqual(@as(u16, 403), (try resolveAndAuthorize(a, ph_bq_del, read_only, false, false, true)).reject.status);
}
