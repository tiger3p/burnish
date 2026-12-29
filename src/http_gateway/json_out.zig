//! HTTP status mappings, Prometheus 0.0.4 metrics renderer, and re-exports of
//! shared SDK JSON/hex/result serializers for `burnish-http`.
//!
//! Strictly depends ONLY on `std` and `burnish_client` (zero Core/product imports).
const std = @import("std");
const A = std.mem.Allocator;
const sdk = @import("sdk_client.zig").sdk;
const wire = sdk.protocol;

pub const max_json_depth = sdk.json_fmt.max_json_depth;
pub const parseStrictDecimal = sdk.json_fmt.parseStrictDecimal;
pub const jsonToUnsigned = sdk.json_fmt.jsonToUnsigned;
pub const checkAllowedKeys = sdk.json_fmt.checkAllowedKeys;
pub const parseValueFromScanner = sdk.json_fmt.parseValueFromScanner;
pub const parseStrictValueBorrowed = sdk.json_fmt.parseStrictValueBorrowed;
pub const skipStrictValue = sdk.json_fmt.skipStrictValue;
pub const encodeHexBuf = sdk.json_fmt.encodeHexBuf;
pub const writeHexString = sdk.json_fmt.writeHexString;
pub const decodeHexFixed = sdk.json_fmt.decodeHexFixed;
pub const decodeHexAlloc = sdk.json_fmt.decodeHexAlloc;
pub const writeJsonString = sdk.json_fmt.writeJsonString;

pub const writeFailure = sdk.result_json.writeFailure;
pub const writeTransportError = sdk.result_json.writeTransportError;
pub const writeMutationResult = sdk.result_json.writeMutationResult;
pub const writeGetEntityResult = sdk.result_json.writeGetEntityResult;
pub const writeSearchResult = sdk.result_json.writeSearchResult;
pub const writeSearchResultValidated = sdk.result_json.writeSearchResultValidated;
pub const writeIngestProgress = sdk.result_json.writeIngestProgress;
pub const writeRoutesProjection = sdk.result_json.writeRoutesProjection;
pub const writeBackupResult = sdk.result_json.writeBackupResult;
pub const writeVerifyBackupResult = sdk.result_json.writeVerifyBackupResult;
pub const writeRestoreResult = sdk.result_json.writeRestoreResult;
pub const writeByQueryResult = sdk.result_json.writeByQueryResult;
pub const writeRotateKeyResult = sdk.result_json.writeRotateKeyResult;
pub const writeSchemaResult = sdk.result_json.writeSchemaResult;
pub const writeLayoutResult = sdk.result_json.writeLayoutResult;
pub const writeMembershipResult = sdk.result_json.writeMembershipResult;
pub const writeOwnerResult = sdk.result_json.writeOwnerResult;
pub const writeCollectionInfoObject = sdk.result_json.writeCollectionInfoObject;
pub const writeCollectionInfo = sdk.result_json.writeCollectionInfo;
pub const writeCollectionUpdate = sdk.result_json.writeCollectionUpdate;
pub const writeCollectionDrop = sdk.result_json.writeCollectionDrop;
pub const writeAnalyzeResult = sdk.result_json.writeAnalyzeResult;
pub const writePrincipalInfoObject = sdk.result_json.writePrincipalInfoObject;
pub const writePrincipalInfo = sdk.result_json.writePrincipalInfo;
pub const writeIamAuthResult = sdk.result_json.writeIamAuthResult;
pub const writeRoleView = sdk.result_json.writeRoleView;
pub const writeRoleList = sdk.result_json.writeRoleList;
pub const writeUserView = sdk.result_json.writeUserView;
pub const writeUserList = sdk.result_json.writeUserList;
pub const writeApiKeyList = sdk.result_json.writeApiKeyList;
pub const writeCreateApiKeyResult = sdk.result_json.writeCreateApiKeyResult;
pub const writeIamDeleteResult = sdk.result_json.writeIamDeleteResult;
pub const writeClusterOverview = sdk.result_json.writeClusterOverview;
pub const writeJobList = sdk.result_json.writeJobList;
pub const writeBackupList = sdk.result_json.writeBackupList;
pub const writeLogList = sdk.result_json.writeLogList;

pub fn httpStatusForIngestDecision(d: wire.ingestion.Decision) u16 {
    return switch (d) {
        .accepted => 200,
        .missing => 404,
        .capacity => 429,
        .stale, .collision, .sealed, .cancelled, .gap => 409,
    };
}

pub fn httpStatusForCode(code: wire.types.Code) u16 {
    return switch (code) {
        .ok => 200,
        .invalid_input, .wrong_domain => 400,
        .unauthorized => 401,
        .forbidden => 403,
        .identity_conflict, .condition_failed => 409,
        .stale_page => 410,
        .input_too_large => 413,
        .resource_exhausted => 429,
        .cancelled => 408,
        .internal_failure => 500,
        .unsupported_capability => 501,
        .unavailable, .moved => 503,
        .deadline_exceeded => 504,
    };
}

pub fn statusText(code: u16) []const u8 {
    return switch (code) {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        413 => "Payload Too Large",
        417 => "Expectation Failed",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        else => "Error",
    };
}

pub fn httpStatusForSchemaDecision(d: wire.schema.Decision) u16 {
    return switch (d) {
        .accepted, .retired => 200,
        .too_large => 413,
        .stale, .occupied, .collision, .inactive, .no_baseline, .incomplete => 409,
    };
}

pub fn httpStatusForLayoutDecision(d: wire.layout.Decision) u16 {
    return switch (d) {
        .accepted, .retired => 200,
        .invalid_target => 400,
        .occupied, .collision, .inactive, .stale, .incomplete => 409,
    };
}

pub fn httpStatusForMembershipDecision(d: wire.membership.Decision) u16 {
    return switch (d) {
        .accepted => 200,
        .unsafe_target => 400,
        .occupied, .collision, .inactive => 409,
    };
}

pub fn httpStatusForOwnerDecision(d: wire.owner.Decision) u16 {
    return switch (d) {
        .accepted => 200,
        .invalid_target => 400,
        .collision, .stale, .inactive, .occupied => 409,
    };
}

pub fn httpStatusForBackupDecision(d: wire.backup.Decision) u16 {
    return switch (d) {
        .accepted => 200,
        .invalid_repo, .corrupt, .incompatible_schema => 400,
        .not_found => 404,
        .collision, .occupied => 409,
    };
}

pub fn httpStatusForByQueryResult(res: wire.lifecycle.ByQueryResult) u16 {
    return switch (res.decision) {
        .accepted => switch (res.phase) {
            .aborted_conflict => 409,
            .failed => 422,
            else => 200,
        },
        .busy => 429,
        .collision => 409,
        .invalid => 400,
        .not_found => 404,
    };
}

pub const AdapterMetrics = struct {
    requests_total: u64,
    errors_total: u64,
    outcome_unknown_total: u64,
    mutate_requests: u64,
    bulk_requests: u64,
    search_requests: u64,
    page_requests: u64,
    status_requests: u64,
    admin_requests: u64 = 0,
    rate_limited_total: u64 = 0,
    compressed_responses_total: u64 = 0,
    reused_requests_total: u64 = 0,
    access_log_dropped_total: u64 = 0,
    active_connections: usize,
    idle_keepalive_connections: usize = 0,
    request_duration_hist: sdk.histogram.Snapshot = .{},
    ready: bool,
};

pub fn renderAdapterPrometheus(a: A, m: AdapterMetrics, sdk_stats: ?sdk.Client.Statistics) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(a);
    errdefer out.deinit();
    const w = &out.writer;
    try w.print(
        \\# HELP burnish_http_up Whether the burnish-http gateway process is running.
        \\# TYPE burnish_http_up gauge
        \\burnish_http_up 1
        \\# HELP burnish_http_ready Whether the upstream SDK client has connected and negotiated domain binding.
        \\# TYPE burnish_http_ready gauge
        \\burnish_http_ready {d}
        \\# HELP burnish_http_active_connections Current in-flight HTTP connections handled by workers.
        \\# TYPE burnish_http_active_connections gauge
        \\burnish_http_active_connections {d}
        \\# HELP burnish_http_idle_keepalive_connections Current parked HTTP/1.1 Keep-Alive connections awaiting reuse.
        \\# TYPE burnish_http_idle_keepalive_connections gauge
        \\burnish_http_idle_keepalive_connections {d}
        \\# HELP burnish_http_requests_total Total HTTP requests handled by burnish-http.
        \\# TYPE burnish_http_requests_total counter
        \\burnish_http_requests_total {d}
        \\# HELP burnish_http_reused_requests_total Total HTTP requests served over reused Keep-Alive connections.
        \\# TYPE burnish_http_reused_requests_total counter
        \\burnish_http_reused_requests_total {d}
        \\# HELP burnish_http_errors_total Total HTTP requests resulting in 4xx or 5xx responses.
        \\# TYPE burnish_http_errors_total counter
        \\burnish_http_errors_total {d}
        \\# HELP burnish_http_rate_limited_total Total HTTP requests rejected with 429 Too Many Requests.
        \\# TYPE burnish_http_rate_limited_total counter
        \\burnish_http_rate_limited_total {d}
        \\# HELP burnish_http_compressed_responses_total Total HTTP responses encoded with gzip or zstd.
        \\# TYPE burnish_http_compressed_responses_total counter
        \\burnish_http_compressed_responses_total {d}
        \\# HELP burnish_http_access_log_dropped_total Total structured access log records dropped due to ring saturation.
        \\# TYPE burnish_http_access_log_dropped_total counter
        \\burnish_http_access_log_dropped_total {d}
        \\# HELP burnish_http_outcome_unknown_total Total mutating/ingest/admin requests whose upstream outcome was uncertain.
        \\# TYPE burnish_http_outcome_unknown_total counter
        \\burnish_http_outcome_unknown_total {d}
        \\# HELP burnish_http_route_requests_total HTTP requests partitioned by logical route group.
        \\# TYPE burnish_http_route_requests_total counter
        \\burnish_http_route_requests_total{{route="mutate"}} {d}
        \\burnish_http_route_requests_total{{route="bulk"}} {d}
        \\burnish_http_route_requests_total{{route="search"}} {d}
        \\burnish_http_route_requests_total{{route="page"}} {d}
        \\burnish_http_route_requests_total{{route="status"}} {d}
        \\burnish_http_route_requests_total{{route="admin"}} {d}
        \\
    , .{
        @intFromBool(m.ready),
        m.active_connections,
        m.idle_keepalive_connections,
        m.requests_total,
        m.reused_requests_total,
        m.errors_total,
        m.rate_limited_total,
        m.compressed_responses_total,
        m.access_log_dropped_total,
        m.outcome_unknown_total,
        m.mutate_requests,
        m.bulk_requests,
        m.search_requests,
        m.page_requests,
        m.status_requests,
        m.admin_requests,
    });
    try m.request_duration_hist.writePrometheus(
        w,
        "burnish_http_request_duration_seconds",
        "HTTP request handling latency distribution in seconds.",
    );
    if (sdk_stats) |st| {
        try w.print(
            \\# HELP burnish_http_sdk_sent_frames_total Total native SDK frames transmitted upstream.
            \\# TYPE burnish_http_sdk_sent_frames_total counter
            \\burnish_http_sdk_sent_frames_total {d}
            \\# HELP burnish_http_sdk_received_frames_total Total native SDK frames received from upstream.
            \\# TYPE burnish_http_sdk_received_frames_total counter
            \\burnish_http_sdk_received_frames_total {d}
            \\# HELP burnish_http_sdk_sent_bytes_total Total plaintext payload bytes sent via native SDK.
            \\# TYPE burnish_http_sdk_sent_bytes_total counter
            \\burnish_http_sdk_sent_bytes_total {d}
            \\# HELP burnish_http_sdk_received_bytes_total Total plaintext payload bytes received via native SDK.
            \\# TYPE burnish_http_sdk_received_bytes_total counter
            \\burnish_http_sdk_received_bytes_total {d}
            \\# HELP burnish_http_sdk_heap_used_bytes Current native SDK heap budget usage in bytes.
            \\# TYPE burnish_http_sdk_heap_used_bytes gauge
            \\burnish_http_sdk_heap_used_bytes {d}
            \\# HELP burnish_http_sdk_heap_limit_bytes Configured native SDK heap budget ceiling in bytes.
            \\# TYPE burnish_http_sdk_heap_limit_bytes gauge
            \\burnish_http_sdk_heap_limit_bytes {d}
            \\
        , .{
            st.sent_frames,
            st.received_frames,
            st.sent_plaintext_bytes,
            st.received_plaintext_bytes,
            st.heap.used,
            st.heap.limit,
        });
    }
    return out.toOwnedSlice();
}

test "DX-2 json_out HTTP status mapping and re-exported SDK codecs" {
    const a = std.testing.allocator;
    try std.testing.expectEqual(@as(u16, 200), httpStatusForIngestDecision(.accepted));
    try std.testing.expectEqual(@as(u16, 404), httpStatusForIngestDecision(.missing));
    try std.testing.expectEqual(@as(u16, 429), httpStatusForIngestDecision(.capacity));
    try std.testing.expectEqual(@as(u16, 409), httpStatusForIngestDecision(.stale));
    try std.testing.expectEqual(@as(u16, 400), httpStatusForLayoutDecision(.invalid_target));
    try std.testing.expectEqual(@as(u16, 429), httpStatusForByQueryResult(.{
        .id = @splat(0),
        .op = .delete_by_query,
        .decision = .busy,
        .phase = .scanning,
        .conflicts_policy = .proceed,
        .cancel_requested = false,
        .snapshot_hlc = 0,
        .version = null,
        .matched = 0,
        .succeeded = 0,
        .version_conflicts = 0,
        .batches = 0,
        .started = 0,
        .completed = 0,
        .message = "",
    }));

    var out: std.Io.Writer.Allocating = .init(a);
    defer out.deinit();
    try writeMutationResult(&out.writer, .{ .rejected = .revision_mismatch }, "rk-1");
    try std.testing.expect(std.mem.indexOf(u8, out.written(), "\"rejection\":\"revision_mismatch\"") != null);
}
