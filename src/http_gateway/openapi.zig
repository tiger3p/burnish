//! Static OpenAPI 3.1.0 Specification for the Burnish HTTP REST Gateway (`ZS-331`).
//!
//! Strictly depends ONLY on `std` (zero Core/product imports).
const std = @import("std");

pub const spec_json: []const u8 =
    \\{
    \\  "openapi": "3.1.0",
    \\  "info": {
    \\    "title": "Burnish REST API",
    \\    "version": "1.0.0",
    \\    "description": "Distributed Multi-Raft + HLC search engine HTTP/JSON REST API covering Collections, Full-Text/Vector/Multi-Hop Relation Search, Bulk/Ingest, By-Query Lifecycle, Cluster Operations, Observability, and Unified IAM/RBAC."
    \\  },
    \\  "components": {
    \\    "securitySchemes": {
    \\      "bearerAuth": {
    \\        "type": "http",
    \\        "scheme": "bearer",
    \\        "description": "Scoped IAM API key (brn_...) or configured gateway bearer token."
    \\      },
    \\      "sessionCookie": {
    \\        "type": "apiKey",
    \\        "in": "cookie",
    \\        "name": "burnish_session",
    \\        "description": "HttpOnly SameSite=Strict session cookie issued by POST /v1/auth/login. State-changing requests must also include X-CSRF-Token."
    \\      }
    \\    }
    \\  },
    \\  "security": [
    \\    { "bearerAuth": [] },
    \\    { "sessionCookie": [] }
    \\  ],
    \\  "paths": {
    \\    "/livez": {
    \\      "get": { "tags": ["Health"], "summary": "Liveness probe", "security": [], "responses": { "200": { "description": "Process alive" } } }
    \\    },
    \\    "/readyz": {
    \\      "get": { "tags": ["Health"], "summary": "Readiness probe", "security": [], "responses": { "200": { "description": "Ready" }, "503": { "description": "Not ready" } } }
    \\    },
    \\    "/healthz": {
    \\      "get": { "tags": ["Health"], "summary": "Combined health probe", "security": [], "responses": { "200": { "description": "Healthy" }, "503": { "description": "Degraded" } } }
    \\    },
    \\    "/metrics": {
    \\      "get": { "tags": ["Observability"], "summary": "Gateway Prometheus metrics", "responses": { "200": { "description": "Prometheus 0.0.4 exposition" } } }
    \\    },
    \\    "/openapi.json": {
    \\      "get": { "tags": ["Meta"], "summary": "OpenAPI 3.1.0 specification", "security": [], "responses": { "200": { "description": "OpenAPI JSON document" } } }
    \\    },
    \\    "/v1/status": {
    \\      "get": { "tags": ["Observability"], "summary": "Gateway & upstream connection status", "responses": { "200": { "description": "Status summary" } } }
    \\    },
    \\    "/v1/routes": {
    \\      "get": { "tags": ["Observability"], "summary": "Sorted shard routing table", "responses": { "200": { "description": "Route projection" } } }
    \\    },
    \\    "/v1/cluster/metrics": {
    \\      "get": { "tags": ["Observability"], "summary": "Proxied node Prometheus metrics", "responses": { "200": { "description": "Prometheus exposition" } } }
    \\    },
    \\    "/v1/auth/login": {
    \\      "post": { "tags": ["Auth"], "summary": "Authenticate IAM user and issue session cookie + CSRF token", "security": [], "responses": { "200": { "description": "Authenticated principal + csrf_token" }, "401": { "description": "Invalid credentials" }, "429": { "description": "Rate limited" } } }
    \\    },
    \\    "/v1/auth/logout": {
    \\      "post": { "tags": ["Auth"], "summary": "Clear session cookie", "security": [], "responses": { "200": { "description": "Logged out" } } }
    \\    },
    \\    "/v1/auth/me": {
    \\      "get": { "tags": ["Auth"], "summary": "Inspect active authenticated principal and effective RBAC permissions", "responses": { "200": { "description": "PrincipalInfo" }, "401": { "description": "Unauthenticated" } } }
    \\    },
    \\    "/v1/security/roles": {
    \\      "get": { "tags": ["Security"], "summary": "List built-in and custom IAM roles", "responses": { "200": { "description": "RoleListResult" }, "403": { "description": "Requires cluster.security" } } }
    \\    },
    \\    "/v1/security/roles/{name}": {
    \\      "put": { "tags": ["Security"], "summary": "Create or update a custom IAM role", "parameters": [{ "name": "name", "in": "path", "required": true, "schema": { "type": "string" } }], "responses": { "200": { "description": "RoleView" }, "409": { "description": "Built-in role immutable" } } },
    \\      "delete": { "tags": ["Security"], "summary": "Delete a custom IAM role", "parameters": [{ "name": "name", "in": "path", "required": true, "schema": { "type": "string" } }], "responses": { "200": { "description": "Deleted" }, "404": { "description": "Not found" } } }
    \\    },
    \\    "/v1/security/users": {
    \\      "get": { "tags": ["Security"], "summary": "List IAM users", "responses": { "200": { "description": "UserListResult" } } }
    \\    },
    \\    "/v1/security/users/{username}": {
    \\      "put": { "tags": ["Security"], "summary": "Create or update an IAM user (Argon2id password hash)", "parameters": [{ "name": "username", "in": "path", "required": true, "schema": { "type": "string" } }], "responses": { "200": { "description": "UserView" } } },
    \\      "delete": { "tags": ["Security"], "summary": "Delete an IAM user (protected against removing last active superadmin)", "parameters": [{ "name": "username", "in": "path", "required": true, "schema": { "type": "string" } }], "responses": { "200": { "description": "Deleted" }, "409": { "description": "Last superadmin protected" } } }
    \\    },
    \\    "/v1/security/api-keys": {
    \\      "get": { "tags": ["Security"], "summary": "List scoped API keys", "responses": { "200": { "description": "ApiKeyListResult" } } },
    \\      "post": { "tags": ["Security"], "summary": "Mint a scoped API key (subset of caller permissions; secret returned once)", "responses": { "201": { "description": "CreateApiKeyResult" }, "403": { "description": "Privilege escalation blocked" } } }
    \\    },
    \\    "/v1/security/api-keys/{id}": {
    \\      "delete": { "tags": ["Security"], "summary": "Revoke an API key by id", "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }], "responses": { "200": { "description": "Revoked" } } }
    \\    },
    \\    "/v1/collections": {
    \\      "get": { "tags": ["Collections"], "summary": "List all collections, fields, references, shard counts, and document counts", "responses": { "200": { "description": "CollectionListResult" } } }
    \\    },
    \\    "/v1/collections/{kind}": {
    \\      "get": { "tags": ["Collections"], "summary": "Inspect single collection schema and shard placements", "parameters": [{ "name": "kind", "in": "path", "required": true, "schema": { "type": "string" } }], "responses": { "200": { "description": "CollectionGetResult" } } },
    \\      "put": { "tags": ["Collections"], "summary": "Create collection with automatic [0, u64_max] shard partitioning and voter placement", "parameters": [{ "name": "kind", "in": "path", "required": true, "schema": { "type": "string" } }], "responses": { "201": { "description": "CollectionInfo" }, "409": { "description": "Already exists" } } },
    \\      "patch": { "tags": ["Collections"], "summary": "Evolve collection schema online", "parameters": [{ "name": "kind", "in": "path", "required": true, "schema": { "type": "string" } }], "responses": { "200": { "description": "CollectionUpdateResult" } } },
    \\      "delete": { "tags": ["Collections"], "summary": "Drop collection and retire all shards", "parameters": [{ "name": "kind", "in": "path", "required": true, "schema": { "type": "string" } }], "responses": { "200": { "description": "CollectionDropResult" } } }
    \\    },
    \\    "/v1/collections/{kind}/_bulk": {
    \\      "post": { "tags": ["Ingest"], "summary": "Collection-scoped bulk put/patch/delete (JSON {items} or application/x-ndjson with default_kind={kind}, pipelined append_slots, and per-item results[])", "parameters": [{ "name": "kind", "in": "path", "required": true, "schema": { "type": "string" } }], "responses": { "200": { "description": "IngestProgress with per-item results[]" }, "400": { "description": "Item-indexed validation error with path and detail" } } }
    \\    },
    \\    "/v1/analyze": {
    \\      "post": { "tags": ["Collections"], "summary": "Tokenize text with a collection field or inline analyzer configuration", "responses": { "200": { "description": "AnalyzeResult" } } }
    \\    },
    \\    "/v1/entities/{kind}/{key}": {
    \\      "get": { "tags": ["Entities"], "summary": "Point-GET entity with optional source filter and consistency mode", "parameters": [{ "name": "kind", "in": "path", "required": true, "schema": { "type": "string" } }, { "name": "key", "in": "path", "required": true, "schema": { "type": "string" } }], "responses": { "200": { "description": "Entity found" }, "404": { "description": "Not found" } } },
    \\      "put": { "tags": ["Entities"], "summary": "Create or replace entity with optional OCC headers (If-Match, If-None-Match)", "parameters": [{ "name": "kind", "in": "path", "required": true, "schema": { "type": "string" } }, { "name": "key", "in": "path", "required": true, "schema": { "type": "string" } }], "responses": { "200": { "description": "Applied" }, "409": { "description": "Condition failed" } } },
    \\      "patch": { "tags": ["Entities"], "summary": "Atomically patch entity fields and reference edits", "parameters": [{ "name": "kind", "in": "path", "required": true, "schema": { "type": "string" } }, { "name": "key", "in": "path", "required": true, "schema": { "type": "string" } }], "responses": { "200": { "description": "Applied" }, "409": { "description": "Condition failed" } } },
    \\      "delete": { "tags": ["Entities"], "summary": "Delete entity with optional OCC headers", "parameters": [{ "name": "kind", "in": "path", "required": true, "schema": { "type": "string" } }, { "name": "key", "in": "path", "required": true, "schema": { "type": "string" } }], "responses": { "200": { "description": "Applied" }, "409": { "description": "Condition failed" } } }
    \\    },
    \\    "/v1/search": {
    \\      "post": { "tags": ["Search"], "summary": "Distributed HLC snapshot search using Burnish Query DSL v2 (Pipeline: kinds, mode, let, query, filter, json_nested + inner_hits, similarity, retrieve [branches, multi-stage prefetch rescore, score_threshold, mmr], score, sort, collapse, min_score, aggs [12 Wimble Core kinds incl. nested, composite, scripted_metric, 7 pipelines, IANA time_zone], suggest, exact_count, source, select, include, highlight, explain, offset, limit, page)", "responses": { "200": { "description": "SearchResult (with named values, inner_hits, aggs, and normalized included table)" }, "400": { "description": "Detailed DSL v2 validation error with path and detail" } } }
    \\    },
    \\    "/v1/pages/next": {
    \\      "post": { "tags": ["Search"], "summary": "Advance a snapshot-isolated search cursor", "responses": { "200": { "description": "SearchResult" }, "410": { "description": "Stale cursor" } } }
    \\    },
    \\    "/v1/pages/close": {
    \\      "post": { "tags": ["Search"], "summary": "Close a search cursor early", "responses": { "200": { "description": "Closed" } } }
    \\    },
    \\    "/v1/bulk": {
    \\      "post": { "tags": ["Ingest"], "summary": "Batch put/patch/delete items (JSON {default_kind, kinds, items} or application/x-ndjson, pipelined append_slots, delete RBAC, and per-item results[])", "responses": { "200": { "description": "IngestProgress with per-item results[]" }, "400": { "description": "Item-indexed validation error with path and detail" } } }
    \\    },
    \\    "/v1/ingest/begin": {
    \\      "post": { "tags": ["Ingest"], "summary": "Begin a resumable chunked bulk ingest session (returns handle, epoch, append_slots)", "responses": { "200": { "description": "IngestProgress" } } }
    \\    },
    \\    "/v1/ingest/append": {
    \\      "post": { "tags": ["Ingest"], "summary": "Append a page to an ingest session (supports optional default_kind, returns per-page results[])", "responses": { "200": { "description": "IngestProgress with page results[]" } } }
    \\    },
    \\    "/v1/ingest/seal": {
    \\      "post": { "tags": ["Ingest"], "summary": "Seal, flush, and commit an ingest session", "responses": { "200": { "description": "IngestProgress" } } }
    \\    },
    \\    "/v1/ingest/cancel": {
    \\      "post": { "tags": ["Ingest"], "summary": "Cancel an open ingest session", "responses": { "200": { "description": "IngestProgress" } } }
    \\    },
    \\    "/v1/ingest/{id}": {
    \\      "get": { "tags": ["Ingest"], "summary": "Query ingest session progress and paginated item results (?from=N&wait_for_terminal=M)", "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }, { "name": "from", "in": "query", "required": false, "schema": { "type": "integer", "minimum": 0 } }, { "name": "wait_for_terminal", "in": "query", "required": false, "schema": { "type": "integer", "minimum": 0 } }], "responses": { "200": { "description": "IngestProgress with paginated results[]" } } }
    \\    },
    \\    "/v1/_delete_by_query": {
    \\      "post": { "tags": ["Lifecycle"], "summary": "Delete entities matching a query asynchronously", "responses": { "200": { "description": "ByQueryResult" } } }
    \\    },
    \\    "/v1/_update_by_query": {
    \\      "post": { "tags": ["Lifecycle"], "summary": "Patch entities matching a query asynchronously", "responses": { "200": { "description": "ByQueryResult" } } }
    \\    },
    \\    "/v1/_by_query/{id}": {
    \\      "get": { "tags": ["Lifecycle"], "summary": "Inspect a by-query task", "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }], "responses": { "200": { "description": "ByQueryResult" } } },
    \\      "delete": { "tags": ["Lifecycle"], "summary": "Cancel a running by-query task", "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }], "responses": { "200": { "description": "ByQueryResult" } } }
    \\    },
    \\    "/v1/_by_query/{id}/_cancel": {
    \\      "post": { "tags": ["Lifecycle"], "summary": "Cancel a running by-query task", "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }], "responses": { "200": { "description": "ByQueryResult" } } }
    \\    },
    \\    "/v1/admin/cluster": {
    \\      "get": { "tags": ["Admin"], "summary": "Unified cluster-wide node telemetry (CPU, 3-pool memory, disk watermark, p50/p95 latency) and shard topology", "responses": { "200": { "description": "ClusterOverviewResult" }, "403": { "description": "Requires cluster.monitor" } } }
    \\    },
    \\    "/v1/admin/jobs": {
    \\      "get": { "tags": ["Admin"], "summary": "Unified list of all MetaState async jobs (schema, layout, membership, owner, backup, restore, by_query)", "responses": { "200": { "description": "JobListResult" }, "403": { "description": "Requires cluster.monitor" } } }
    \\    },
    \\    "/v1/admin/backups": {
    \\      "get": { "tags": ["Admin"], "summary": "List verified BRBCK001 backup manifests in a repository", "parameters": [{ "name": "repo", "in": "query", "required": true, "schema": { "type": "string" } }], "responses": { "200": { "description": "BackupListResult" }, "403": { "description": "Requires cluster.backup" } } }
    \\    },
    \\    "/v1/admin/logs/audit": {
    \\      "get": { "tags": ["Admin"], "summary": "Read recent cluster-wide security audit log records from in-memory ring buffers", "parameters": [{ "name": "limit", "in": "query", "required": false, "schema": { "type": "integer", "minimum": 1, "maximum": 500, "default": 100 } }], "responses": { "200": { "description": "LogListResult" }, "403": { "description": "Requires audit.read" } } }
    \\    },
    \\    "/v1/admin/logs/slow": {
    \\      "get": { "tags": ["Admin"], "summary": "Read recent cluster-wide slow query/write records from in-memory ring buffers", "parameters": [{ "name": "limit", "in": "query", "required": false, "schema": { "type": "integer", "minimum": 1, "maximum": 500, "default": 100 } }], "responses": { "200": { "description": "LogListResult" }, "403": { "description": "Requires audit.read" } } }
    \\    },
    \\    "/v1/admin/schema": {
    \\      "post": { "tags": ["Admin"], "summary": "Begin low-level binary schema task", "responses": { "200": { "description": "SchemaResult" } } }
    \\    },
    \\    "/v1/admin/schema/cancel": {
    \\      "post": { "tags": ["Admin"], "summary": "Cancel an active schema task by task id", "responses": { "200": { "description": "SchemaResult" } } }
    \\    },
    \\    "/v1/admin/schema/{id}": {
    \\      "get": { "tags": ["Admin"], "summary": "Inspect schema task status (?wait_terminal=bool)", "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }, { "name": "wait_terminal", "in": "query", "required": false, "schema": { "type": "boolean" } }], "responses": { "200": { "description": "SchemaResult" } } },
    \\      "delete": { "tags": ["Admin"], "summary": "Cancel an active schema task", "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }], "responses": { "200": { "description": "SchemaResult" } } }
    \\    },
    \\    "/v1/admin/layout": {
    \\      "post": { "tags": ["Admin"], "summary": "Begin shard split, merge, or rebalance task", "responses": { "200": { "description": "LayoutResult" } } }
    \\    },
    \\    "/v1/admin/layout/cancel": {
    \\      "post": { "tags": ["Admin"], "summary": "Cancel an active layout task by task id", "responses": { "200": { "description": "LayoutResult" } } }
    \\    },
    \\    "/v1/admin/layout/{id}": {
    \\      "get": { "tags": ["Admin"], "summary": "Inspect layout task status (?wait_terminal=bool)", "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }, { "name": "wait_terminal", "in": "query", "required": false, "schema": { "type": "boolean" } }], "responses": { "200": { "description": "LayoutResult" } } },
    \\      "delete": { "tags": ["Admin"], "summary": "Cancel an active layout task", "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }], "responses": { "200": { "description": "LayoutResult" } } }
    \\    },
    \\    "/v1/admin/membership": {
    \\      "post": { "tags": ["Admin"], "summary": "Begin Meta-Raft cluster membership change", "responses": { "200": { "description": "MembershipResult" } } }
    \\    },
    \\    "/v1/admin/membership/{id}": {
    \\      "get": { "tags": ["Admin"], "summary": "Inspect membership task status (?wait_terminal=bool)", "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }, { "name": "wait_terminal", "in": "query", "required": false, "schema": { "type": "boolean" } }], "responses": { "200": { "description": "MembershipResult" } } }
    \\    },
    \\    "/v1/admin/owner": {
    \\      "post": { "tags": ["Admin"], "summary": "Begin shard leader handoff", "responses": { "200": { "description": "OwnerResult" } } }
    \\    },
    \\    "/v1/admin/owner/{id}": {
    \\      "get": { "tags": ["Admin"], "summary": "Inspect owner handoff task status (?wait_terminal=bool)", "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }, { "name": "wait_terminal", "in": "query", "required": false, "schema": { "type": "boolean" } }], "responses": { "200": { "description": "OwnerResult" } } }
    \\    },
    \\    "/v1/admin/backup": {
    \\      "post": { "tags": ["Admin"], "summary": "Begin incremental content-addressed cluster backup", "responses": { "200": { "description": "BackupResult" } } }
    \\    },
    \\    "/v1/admin/backup/verify": {
    \\      "post": { "tags": ["Admin"], "summary": "Cryptographically verify a backup manifest and all blobs", "responses": { "200": { "description": "VerifyResult" }, "422": { "description": "Verification failed" } } }
    \\    },
    \\    "/v1/admin/backup/{id}": {
    \\      "get": { "tags": ["Admin"], "summary": "Inspect backup task status (?wait_terminal=bool)", "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }, { "name": "wait_terminal", "in": "query", "required": false, "schema": { "type": "boolean" } }], "responses": { "200": { "description": "BackupResult" } } }
    \\    },
    \\    "/v1/admin/restore": {
    \\      "post": { "tags": ["Admin"], "summary": "Begin cluster restore from backup repository", "responses": { "200": { "description": "RestoreResult" } } }
    \\    },
    \\    "/v1/admin/restore/{id}": {
    \\      "get": { "tags": ["Admin"], "summary": "Inspect restore task status (?wait_terminal=bool)", "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }, { "name": "wait_terminal", "in": "query", "required": false, "schema": { "type": "boolean" } }], "responses": { "200": { "description": "RestoreResult" } } }
    \\    },
    \\    "/v1/admin/encryption/rotate": {
    \\      "post": { "tags": ["Admin"], "summary": "Rotate cluster at-rest encryption DEK", "responses": { "200": { "description": "RotateKeyResult" } } }
    \\    }
    \\  }
    \\}
    \\
;

test "ZS-331 OpenAPI 3.1.0 specification parses as valid JSON with all platform endpoints" {
    const a = std.testing.allocator;
    var parsed = try std.json.parseFromSlice(std.json.Value, a, spec_json, .{});
    defer parsed.deinit();
    const root = parsed.value.object;
    try std.testing.expectEqualStrings("3.1.0", root.get("openapi").?.string);
    const paths = root.get("paths").?.object;
    try std.testing.expect(paths.get("/v1/admin/cluster") != null);
    try std.testing.expect(paths.get("/v1/admin/jobs") != null);
    try std.testing.expect(paths.get("/v1/admin/backups") != null);
    try std.testing.expect(paths.get("/v1/admin/logs/audit") != null);
    try std.testing.expect(paths.get("/v1/admin/logs/slow") != null);
    try std.testing.expect(paths.get("/v1/admin/schema/cancel") != null);
    try std.testing.expect(paths.get("/v1/admin/schema/{id}") != null);
    try std.testing.expect(paths.get("/v1/admin/layout/cancel") != null);
    try std.testing.expect(paths.get("/v1/admin/layout/{id}") != null);
    try std.testing.expect(paths.get("/v1/admin/membership/{id}") != null);
    try std.testing.expect(paths.get("/v1/admin/owner/{id}") != null);
    try std.testing.expect(paths.get("/v1/admin/backup/{id}") != null);
    try std.testing.expect(paths.get("/v1/admin/restore/{id}") != null);
    try std.testing.expect(paths.get("/v1/collections/{kind}") != null);
    try std.testing.expect(paths.get("/v1/auth/login") != null);
    try std.testing.expect(paths.get("/v1/search") != null);
    try std.testing.expect(paths.get("/openapi.json") != null);
}
