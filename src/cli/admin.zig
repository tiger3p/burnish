//! Operational Control-Plane CLI (`burnish admin`, `ZS-294` `[GA-CLI-1]`).
//!
//! Speaks ONLY the authenticated native TLS protocol via `sdk.Client` (`CONTRACT-CLIENT`).
//! Provides human-friendly & `--json` scriptable operations across:
//! - `status` / `routes`
//! - `schema get|apply|cancel` (compiles human JSON schema evolution specs or raw `BRSCHEMA` hex)
//! - `layout get|split|merge|rebalance|cancel`
//! - `membership get|add|remove|set`
//! - `owner get|transfer`
//! - `ingest get|cancel`
//! - `backup create|get|verify`
//! - `restore run|get`
//! - `by-query delete|update|get|cancel`
//! - `encryption rotate`
//!
//! Deterministic exit codes:
//! - `0`: success (and terminal success when `--wait` is specified)
//! - `1`: runtime / transport error
//! - `2`: invalid CLI usage, bad JSON/spec, or missing `--yes` / `--confirm` on destructive ops
//! - `3`: authentication or RBAC authorization denied (`Unauthorized`, `Forbidden`)
//! - `4`: deadline / timeout exceeded (`DeadlineExceeded`, `ObservationTimedOut`)
//! - `5`: control-plane rejection / non-accepted decision (`occupied`, `collision`, `stale`,
//!        `unsafe_target`, `failed`, `cancelled`, `OutcomeUnknown`, or task/session not found)
const std = @import("std");
const A = std.mem.Allocator;
const Io = std.Io;
const sdk = @import("../client.zig");
const wire = sdk.protocol;
const Provider = @import("wimble_kernel").analysis.analyzer.Provider;
const admin_render = @import("admin_render.zig");
const client_config = @import("client_config.zig");

pub const ExitCode = admin_render.ExitCode;
pub const compileSchemaApplySpec = admin_render.compileSchemaApplySpec;
const AdminTaskKind = admin_render.AdminTaskKind;
const reportCliError = admin_render.reportCliError;
const classifyError = admin_render.classifyError;
const reportWireFailure = admin_render.reportWireFailure;
const isTaskTerminal = admin_render.isTaskTerminal;
const renderTaskValue = admin_render.renderTaskValue;
const renderIngestResultValue = admin_render.renderIngestResultValue;

const ConnectedAdmin = client_config.ConnectedClient;
const readFileBounded = client_config.readFileBounded;

const CommonFlags = struct {
    json: bool = false,
    wait: bool = false,
    confirmed: bool = false,
    timeout_ms: ?u64 = null,
    explicit_id: ?[16]u8 = null,
};

const RebalancePartitionSpec = struct {
    scope: u64,
    nodes: []const u64,
};

const RebalanceSpecFile = struct {
    expected: ?[]const u8 = null,
    partitions: ?[]const RebalancePartitionSpec = null,
    rebalance: ?[]const RebalancePartitionSpec = null,
};

pub fn printUsage(out: *Io.Writer) !void {
    try out.writeAll(
        \\usage: burnish [Korean options] admin <client.json> <subcommand> [options]
        \\
        \\subcommands:
        \\  status                                         cluster domain, route summary, leaders, SDK stats
        \\  routes [--kind KIND]                           routing projection table & active shard leaders
        \\  schema get <id_hex> [--wait]                   inspect or await schema transition task
        \\  schema apply <spec.json> [--id HEX] [--wait]   compile JSON/BRSCHEMA spec and apply online
        \\  schema cancel <id_hex> --yes                   cancel or retire schema task
        \\  layout get <id_hex> [--wait]                   inspect or await layout transition task
        \\  layout split --source-scope S --left-scope L --left-nodes CSV --right-scope R --right-nodes CSV
        \\               [--split-key U64|mid] [--expected HEX|auto] --yes [--id HEX] [--wait]
        \\  layout merge --left-scope L --right-scope R --target-scope T --target-nodes CSV
        \\               [--expected HEX|auto] --yes [--id HEX] [--wait]
        \\  layout rebalance <spec.json> [--expected HEX|auto] --yes [--id HEX] [--wait]
        \\  layout cancel <id_hex> --yes                   cancel or retire layout task
        \\  membership get <id_hex> [--wait]               inspect or await Group 0 membership task
        \\  membership add <node_id> --voters CSV [--learners CSV] [--as-learner] --yes [--id HEX] [--wait]
        \\  membership remove <node_id> --voters CSV [--learners CSV] --yes [--id HEX] [--wait]
        \\  membership set --voters CSV [--learners CSV] --yes [--id HEX] [--wait]
        \\  owner get <id_hex> [--wait]                    inspect or await shard leader handoff
        \\  owner transfer --scope S --node N --endpoint HOST:PORT [--server-name NAME] [--expected N] [--wait]
        \\  ingest get <id_hex> [--from U64] [--wait-items U64]
        \\  ingest cancel <id_hex> --epoch U64 --yes       abort open bulk ingest session
        \\  backup create --repo DIR [--parent HEX] [--id HEX] [--wait]
        \\  backup get <id_hex> [--wait]                   inspect or await backup task
        \\  backup verify --repo DIR [--backup-id HEX]     verify BRBCK001 manifest & blob digests/AEAD
        \\  restore run --repo DIR [--backup-id HEX] [--kind KIND...] --yes [--id HEX] [--wait]
        \\  restore get <id_hex> [--wait]                  inspect or await restore task
        \\  by-query delete <spec.json> --yes [--id HEX] [--wait]
        \\  by-query update <spec.json> --yes [--id HEX] [--wait]
        \\  by-query get <id_hex> [--wait]                 inspect or await by-query task
        \\  by-query cancel <id_hex> --yes                 cancel active by-query task
        \\  encryption rotate [--cipher NAME] --yes        rotate cluster at-rest primary DEK online
        \\
        \\common options:
        \\  --json             emit single-line machine-readable JSON on stdout
        \\  --wait             await terminal task completion via server condition notification
        \\  --timeout-ms N     bound connection handshake and RPC/wait deadline in milliseconds
        \\  --id <32-hex>      explicit 16-byte idempotent task ID
        \\  --yes, --confirm   confirm topology/membership/drop/cancel mutations
        \\
        \\exit codes: 0=ok, 1=runtime/transport, 2=usage/confirmation, 3=auth/forbidden, 4=timeout, 5=rejected
        \\
    );
}

pub fn run(
    a: A,
    io: Io,
    args: []const []const u8,
    providers: []const Provider,
    out: *Io.Writer,
    err_out: *Io.Writer,
) !u8 {
    if (args.len == 0 or std.mem.eql(u8, args[0], "--help") or std.mem.eql(u8, args[0], "-h") or std.mem.eql(u8, args[0], "help")) {
        try printUsage(out);
        return ExitCode.ok;
    }
    const want_json_hint = scanJsonFlagHint(args);
    if (args.len < 2) {
        try reportCliError(out, err_out, want_json_hint, ExitCode.usage, "missing_subcommand", "expected: burnish admin <client.json> <subcommand> ...");
        return ExitCode.usage;
    }

    const client_cfg_path = args[0];
    const group = args[1];
    if (std.mem.eql(u8, group, "--help") or std.mem.eql(u8, group, "-h")) {
        try printUsage(out);
        return ExitCode.ok;
    }
    const tail = args[2..];

    return executeCommand(a, io, client_cfg_path, group, tail, providers, out, err_out, want_json_hint) catch |err| {
        const mapped = classifyError(err);
        try reportCliError(out, err_out, want_json_hint, mapped.code, mapped.tag, @errorName(err));
        return mapped.code;
    };
}

fn scanJsonFlagHint(args: []const []const u8) bool {
    for (args) |arg| {
        if (std.mem.eql(u8, arg, "--json")) return true;
    }
    return false;
}

fn fetchTaskStatus(
    comptime kind: AdminTaskKind,
    conn: *ConnectedAdmin,
    io: Io,
    dom: [16]u8,
    id: [16]u8,
    wait_terminal: bool,
) !*sdk.Result {
    const opts = try conn.callOptions(io);
    return switch (kind) {
        .schema => conn.client.schemaSync(.get_schema, .{ .domain = dom, .id = id, .wait_terminal = wait_terminal }, opts),
        .layout => conn.client.layoutSync(.get_layout, .{ .domain = dom, .id = id, .wait_terminal = wait_terminal }, opts),
        .membership => conn.client.membershipSync(.get_membership, .{ .domain = dom, .id = id, .wait_terminal = wait_terminal }, opts),
        .owner => conn.client.ownerSync(.get_owner, .{ .domain = dom, .id = id, .wait_terminal = wait_terminal }, opts),
        .backup => conn.client.backupSync(.get_backup, .{ .domain = dom, .id = id, .wait_terminal = wait_terminal }, opts),
        .restore => conn.client.restoreSync(.get_restore, .{ .domain = dom, .id = id, .wait_terminal = wait_terminal }, opts),
        .by_query => conn.client.byQuerySync(.get_by_query, .{ .domain = dom, .id = id, .wait_terminal = wait_terminal }, opts),
    };
}

fn observeAndRenderTask(
    comptime kind: AdminTaskKind,
    conn: *ConnectedAdmin,
    io: Io,
    dom: [16]u8,
    id: [16]u8,
    wait_terminal: bool,
    json_mode: bool,
    is_cancel: bool,
    out: *Io.Writer,
    err_out: *Io.Writer,
) !u8 {
    while (true) {
        const rpc_start_ns = Io.Clock.awake.now(io).nanoseconds;
        const res = try fetchTaskStatus(kind, conn, io, dom, id, wait_terminal);
        defer res.release();
        switch (res.value()) {
            .failure => |fail| {
                if (wait_terminal and fail.code == .deadline_exceeded) {
                    const now = Io.Clock.awake.now(io).nanoseconds;
                    if (now < conn.overall_deadline_ns and now - rpc_start_ns >= 1 * std.time.ns_per_s) {
                        continue;
                    }
                }
                return reportWireFailure(fail, json_mode, out, err_out);
            },
            else => |uval| {
                const expected_tag = @field(std.meta.Tag(@TypeOf(uval)), @tagName(kind));
                if (std.meta.activeTag(uval) != expected_tag) return error.UnexpectedResult;
                const payload = @field(uval, @tagName(kind));
                if (!wait_terminal or isTaskTerminal(kind, payload)) {
                    return renderTaskValue(kind, payload, json_mode, is_cancel, out, err_out);
                }
                return error.ObservationTimedOut;
            },
        }
    }
}

fn finishBeginTask(
    comptime kind: AdminTaskKind,
    conn: *ConnectedAdmin,
    io: Io,
    dom: [16]u8,
    id: [16]u8,
    res: *sdk.Result,
    wait_terminal: bool,
    json_mode: bool,
    out: *Io.Writer,
    err_out: *Io.Writer,
) !u8 {
    switch (res.value()) {
        .failure => |fail| return reportWireFailure(fail, json_mode, out, err_out),
        else => |uval| {
            const expected_tag = @field(std.meta.Tag(@TypeOf(uval)), @tagName(kind));
            if (std.meta.activeTag(uval) != expected_tag) return error.UnexpectedResult;
            const payload = @field(uval, @tagName(kind));
            const require_accepted = switch (kind) {
                .schema, .layout, .membership, .owner => true,
                .backup, .restore, .by_query => false,
            };
            if (require_accepted and payload.decision != .accepted) {
                return renderTaskValue(kind, payload, json_mode, false, out, err_out);
            }
            if (wait_terminal and !isTaskTerminal(kind, payload)) {
                return observeAndRenderTask(kind, conn, io, dom, id, true, json_mode, false, out, err_out);
            }
            return renderTaskValue(kind, payload, json_mode, false, out, err_out);
        },
    }
}

fn runTaskGetSubcommand(
    comptime kind: AdminTaskKind,
    a: A,
    io: Io,
    cfg_path: []const u8,
    rest: []const []const u8,
    out: *Io.Writer,
    err_out: *Io.Writer,
) !u8 {
    if (rest.len == 0) return error.InvalidArguments;
    const id = try decodeHexFixed(16, rest[0]);
    var common = CommonFlags{};
    var idx: usize = 1;
    while (idx < rest.len) {
        if (try consumeCommonFlag(rest, &idx, &common)) continue;
        return error.UnknownFlag;
    }
    try validateAllowedCommonFlags(common, true, false);
    var conn = try ConnectedAdmin.open(a, io, cfg_path, common.timeout_ms);
    defer conn.close();
    const dom = try conn.client.domain();
    return observeAndRenderTask(kind, &conn, io, dom, id, common.wait, common.json, false, out, err_out);
}

fn runTaskCancelSubcommand(
    comptime kind: AdminTaskKind,
    a: A,
    io: Io,
    cfg_path: []const u8,
    rest: []const []const u8,
    confirm_label: []const u8,
    out: *Io.Writer,
    err_out: *Io.Writer,
) !u8 {
    if (rest.len == 0) return error.InvalidArguments;
    const id = try decodeHexFixed(16, rest[0]);
    var common = CommonFlags{};
    var idx: usize = 1;
    while (idx < rest.len) {
        if (try consumeCommonFlag(rest, &idx, &common)) continue;
        return error.UnknownFlag;
    }
    try validateAllowedCommonFlags(common, false, false);
    if (try requireConfirmed(common, confirm_label, out, err_out)) |ec| return ec;

    var conn = try ConnectedAdmin.open(a, io, cfg_path, common.timeout_ms);
    defer conn.close();
    const dom = try conn.client.domain();
    const opts = try conn.callOptions(io);
    const res = switch (kind) {
        .schema => try conn.client.schemaSync(.cancel_schema, .{ .domain = dom, .id = id }, opts),
        .layout => try conn.client.layoutSync(.cancel_layout, .{ .domain = dom, .id = id }, opts),
        .by_query => try conn.client.byQuerySync(.cancel_by_query, .{ .domain = dom, .id = id }, opts),
        else => unreachable,
    };
    defer res.release();
    switch (res.value()) {
        .failure => |fail| return reportWireFailure(fail, common.json, out, err_out),
        else => |uval| {
            const expected_tag = @field(std.meta.Tag(@TypeOf(uval)), @tagName(kind));
            if (std.meta.activeTag(uval) != expected_tag) return error.UnexpectedResult;
            return renderTaskValue(kind, @field(uval, @tagName(kind)), common.json, true, out, err_out);
        },
    }
}

fn consumeCommonFlag(args: []const []const u8, idx: *usize, common: *CommonFlags) !bool {
    const arg = args[idx.*];
    if (std.mem.eql(u8, arg, "--json")) {
        common.json = true;
        idx.* += 1;
        return true;
    }
    if (std.mem.eql(u8, arg, "--wait")) {
        common.wait = true;
        idx.* += 1;
        return true;
    }
    if (std.mem.eql(u8, arg, "--yes") or std.mem.eql(u8, arg, "--confirm")) {
        common.confirmed = true;
        idx.* += 1;
        return true;
    }
    if (std.mem.eql(u8, arg, "--timeout-ms")) {
        if (idx.* + 1 >= args.len) return error.InvalidArguments;
        const v = std.fmt.parseInt(u64, args[idx.* + 1], 10) catch return error.InvalidArguments;
        if (v == 0) return error.InvalidArguments;
        _ = std.math.mul(u64, v, std.time.ns_per_ms) catch return error.InvalidArguments;
        common.timeout_ms = v;
        idx.* += 2;
        return true;
    }
    if (std.mem.eql(u8, arg, "--id")) {
        if (idx.* + 1 >= args.len) return error.InvalidArguments;
        common.explicit_id = try decodeHexFixed(16, args[idx.* + 1]);
        idx.* += 2;
        return true;
    }
    return false;
}

fn validateAllowedCommonFlags(common: CommonFlags, allow_wait: bool, allow_id: bool) !void {
    if (!allow_wait and common.wait) return error.UnknownFlag;
    if (!allow_id and common.explicit_id != null) return error.UnknownFlag;
}

fn resolveTaskId(io: Io, common: CommonFlags) ![16]u8 {
    if (common.explicit_id) |id| return id;
    var gen: [16]u8 = undefined;
    try io.randomSecure(&gen);
    return gen;
}

fn requireConfirmed(common: CommonFlags, op_label: []const u8, out: *Io.Writer, err_out: *Io.Writer) !?u8 {
    if (common.confirmed) return null;
    var msg_buf: [192]u8 = undefined;
    const msg = std.fmt.bufPrint(&msg_buf, "`{s}` mutates cluster topology/lifecycle; pass `--yes` (or `--confirm`) to proceed", .{op_label}) catch "pass `--yes` to confirm";
    try reportCliError(out, err_out, common.json, ExitCode.usage, "confirmation_required", msg);
    return ExitCode.usage;
}

fn executeCommand(
    a: A,
    io: Io,
    client_cfg_path: []const u8,
    group: []const u8,
    tail: []const []const u8,
    providers: []const Provider,
    out: *Io.Writer,
    err_out: *Io.Writer,
    _: bool,
) !u8 {
    if (std.mem.eql(u8, group, "status")) {
        return cmdStatus(a, io, client_cfg_path, tail, out, err_out);
    }
    if (std.mem.eql(u8, group, "routes")) {
        return cmdRoutes(a, io, client_cfg_path, tail, out, err_out);
    }
    if (std.mem.eql(u8, group, "schema")) {
        return cmdSchema(a, io, client_cfg_path, tail, providers, out, err_out);
    }
    if (std.mem.eql(u8, group, "layout")) {
        return cmdLayout(a, io, client_cfg_path, tail, out, err_out);
    }
    if (std.mem.eql(u8, group, "membership")) {
        return cmdMembership(a, io, client_cfg_path, tail, out, err_out);
    }
    if (std.mem.eql(u8, group, "owner")) {
        return cmdOwner(a, io, client_cfg_path, tail, out, err_out);
    }
    if (std.mem.eql(u8, group, "ingest")) {
        return cmdIngest(a, io, client_cfg_path, tail, out, err_out);
    }
    if (std.mem.eql(u8, group, "backup")) {
        return cmdBackup(a, io, client_cfg_path, tail, out, err_out);
    }
    if (std.mem.eql(u8, group, "restore")) {
        return cmdRestore(a, io, client_cfg_path, tail, out, err_out);
    }
    if (std.mem.eql(u8, group, "by-query") or std.mem.eql(u8, group, "by_query")) {
        return cmdByQuery(a, io, client_cfg_path, tail, out, err_out);
    }
    if (std.mem.eql(u8, group, "encryption")) {
        return cmdEncryption(a, io, client_cfg_path, tail, out, err_out);
    }
    return error.Usage;
}

// =============================================================================
// 1. `status` & `routes`
// =============================================================================

fn cmdStatus(a: A, io: Io, cfg_path: []const u8, tail: []const []const u8, out: *Io.Writer, err_out: *Io.Writer) !u8 {
    var common = CommonFlags{};
    var idx: usize = 0;
    while (idx < tail.len) {
        if (try consumeCommonFlag(tail, &idx, &common)) continue;
        return error.UnknownFlag;
    }
    try validateAllowedCommonFlags(common, false, false);

    var conn = try ConnectedAdmin.open(a, io, cfg_path, common.timeout_ms);
    defer conn.close();

    const dom = try conn.client.domain();
    const stats = try conn.client.statistics();
    const res = try conn.client.routesSync(null, try conn.callOptions(io));
    defer res.release();
    switch (res.value()) {
        .failure => |fail| return reportWireFailure(fail, common.json, out, err_out),
        .routes => |proj| {
            var dom_hex: [32]u8 = undefined;
            var rev_hex: [64]u8 = undefined;
            _ = encodeHexBuf(&dom_hex, &dom);
            _ = encodeHexBuf(&rev_hex, &proj.revision);

            var unique_kinds: std.ArrayList([]const u8) = .empty;
            defer unique_kinds.deinit(a);
            var leader_nodes: std.ArrayList(u64) = .empty;
            defer leader_nodes.deinit(a);
            var direct_ranges: usize = 0;

            for (proj.routes) |entry| {
                var seen_k = false;
                for (unique_kinds.items) |k| if (std.mem.eql(u8, k, entry.kind)) {
                    seen_k = true;
                    break;
                };
                if (!seen_k) try unique_kinds.append(a, entry.kind);
                if (entry.destination) |dest| {
                    var seen_n = false;
                    for (leader_nodes.items) |nid| if (nid == dest.node) {
                        seen_n = true;
                        break;
                    };
                    if (!seen_n) try leader_nodes.append(a, dest.node);
                } else {
                    direct_ranges += 1;
                }
            }
            std.mem.sortUnstable(u64, leader_nodes.items, {}, std.sort.asc(u64));

            if (common.json) {
                try std.json.Stringify.value(.{
                    .ok = true,
                    .ready = true,
                    .domain = &dom_hex,
                    .routing_revision = &rev_hex,
                    .route_ranges = proj.routes.len,
                    .direct_ranges = direct_ranges,
                    .kinds = unique_kinds.items,
                    .leader_nodes = leader_nodes.items,
                    .sdk = .{
                        .call_capacity = conn.client.callCapacity(),
                        .seed_count = conn.client.seedCount(),
                        .sent_frames = stats.sent_frames,
                        .received_frames = stats.received_frames,
                        .heap_used_bytes = stats.heap.used,
                        .heap_limit_bytes = stats.heap.limit,
                    },
                }, .{}, out);
                try out.writeByte('\n');
            } else {
                try out.print(
                    "status: ready\ndomain: {s}\nrouting_revision: {s}\nroute_ranges: {d} (direct={d})\nkinds ({d}):",
                    .{ &dom_hex, &rev_hex, proj.routes.len, direct_ranges, unique_kinds.items.len },
                );
                for (unique_kinds.items) |k| try out.print(" {s}", .{k});
                try out.print("\nleader_nodes ({d}):", .{leader_nodes.items.len});
                for (leader_nodes.items) |nid| try out.print(" {d}", .{nid});
                try out.print("\nsdk_frames: tx={d} rx={d} heap={d}/{d}B\n", .{
                    stats.sent_frames,
                    stats.received_frames,
                    stats.heap.used,
                    stats.heap.limit,
                });
            }
            return ExitCode.ok;
        },
        else => return error.UnexpectedResult,
    }
}

fn cmdRoutes(a: A, io: Io, cfg_path: []const u8, tail: []const []const u8, out: *Io.Writer, err_out: *Io.Writer) !u8 {
    var common = CommonFlags{};
    var kind_filter: ?[]const u8 = null;
    var idx: usize = 0;
    while (idx < tail.len) {
        if (try consumeCommonFlag(tail, &idx, &common)) continue;
        if (std.mem.eql(u8, tail[idx], "--kind")) {
            if (idx + 1 >= tail.len) return error.InvalidArguments;
            kind_filter = tail[idx + 1];
            idx += 2;
            continue;
        }
        return error.UnknownFlag;
    }
    try validateAllowedCommonFlags(common, false, false);

    var conn = try ConnectedAdmin.open(a, io, cfg_path, common.timeout_ms);
    defer conn.close();

    const res = try conn.client.routesSync(null, try conn.callOptions(io));
    defer res.release();
    switch (res.value()) {
        .failure => |fail| return reportWireFailure(fail, common.json, out, err_out),
        .routes => |proj| {
            var rev_hex: [64]u8 = undefined;
            _ = encodeHexBuf(&rev_hex, &proj.revision);

            if (common.json) {
                try out.print("{{\"ok\":true,\"revision\":\"{s}\",\"routes\":[", .{&rev_hex});
                var first_out = true;
                for (proj.routes) |entry| {
                    if (kind_filter) |kf| if (!std.mem.eql(u8, entry.kind, kf)) continue;
                    if (!first_out) try out.writeByte(',');
                    first_out = false;
                    try out.writeAll("{\"kind\":");
                    try std.json.Stringify.encodeJsonString(entry.kind, .{}, out);
                    try out.print(",\"first\":{d},\"last\":{d},\"destination\":", .{ entry.first, entry.last });
                    if (entry.destination) |d| {
                        try out.print("{{\"node\":{d},\"host\":", .{d.node});
                        try std.json.Stringify.encodeJsonString(d.endpoint.host, .{}, out);
                        try out.print(",\"port\":{d},\"server_name\":", .{d.endpoint.port});
                        try std.json.Stringify.encodeJsonString(d.endpoint.server_name, .{}, out);
                        try out.writeAll("}}");
                    } else {
                        try out.writeAll("null}");
                    }
                }
                try out.writeAll("]}\n");
            } else {
                try out.print("revision: {s}\n", .{&rev_hex});
                for (proj.routes) |entry| {
                    if (kind_filter) |kf| if (!std.mem.eql(u8, entry.kind, kf)) continue;
                    if (entry.destination) |d| {
                        if (std.mem.indexOfScalar(u8, d.endpoint.host, ':') != null) {
                            try out.print("  kind={s} range=[{d}..{d}] leader_node={d} endpoint=[{s}]:{d}\n", .{
                                entry.kind,
                                entry.first,
                                entry.last,
                                d.node,
                                d.endpoint.host,
                                d.endpoint.port,
                            });
                        } else {
                            try out.print("  kind={s} range=[{d}..{d}] leader_node={d} endpoint={s}:{d}\n", .{
                                entry.kind,
                                entry.first,
                                entry.last,
                                d.node,
                                d.endpoint.host,
                                d.endpoint.port,
                            });
                        }
                    } else {
                        try out.print("  kind={s} range=[{d}..{d}] leader=local/bootstrap\n", .{ entry.kind, entry.first, entry.last });
                    }
                }
            }
            return ExitCode.ok;
        },
        else => return error.UnexpectedResult,
    }
}

// =============================================================================
// 2. `schema get | apply | cancel` (with Human JSON -> Canonical `BRSCHEMA` Compiler)
// =============================================================================

fn cmdSchema(
    a: A,
    io: Io,
    cfg_path: []const u8,
    tail: []const []const u8,
    providers: []const Provider,
    out: *Io.Writer,
    err_out: *Io.Writer,
) !u8 {
    if (tail.len == 0) return error.Usage;
    const action = tail[0];
    const rest = tail[1..];

    if (std.mem.eql(u8, action, "get")) {
        return runTaskGetSubcommand(.schema, a, io, cfg_path, rest, out, err_out);
    }

    if (std.mem.eql(u8, action, "cancel")) {
        return runTaskCancelSubcommand(.schema, a, io, cfg_path, rest, "schema cancel", out, err_out);
    }

    if (std.mem.eql(u8, action, "apply")) {
        if (rest.len == 0) return error.InvalidArguments;
        const spec_path = rest[0];
        var common = CommonFlags{};
        var idx: usize = 1;
        while (idx < rest.len) {
            if (try consumeCommonFlag(rest, &idx, &common)) continue;
            return error.UnknownFlag;
        }
        try validateAllowedCommonFlags(common, true, true);

        const raw_spec = try readFileBounded(a, io, spec_path, 4 * 1024 * 1024);
        defer a.free(raw_spec);
        const compiled = try compileSchemaApplySpec(a, io, raw_spec, providers);
        defer compiled.deinit(a);

        if (compiled.has_drops) {
            if (try requireConfirmed(common, "schema apply (dropping fields/relations)", out, err_out)) |ec| return ec;
        }

        const id = try resolveTaskId(io, common);
        var conn = try ConnectedAdmin.open(a, io, cfg_path, common.timeout_ms);
        defer conn.close();
        const dom = try conn.client.domain();

        const res = try conn.client.schemaSync(
            .begin_schema,
            .{ .domain = dom, .id = id, .definition = compiled.bytes },
            try conn.callOptions(io),
        );
        defer res.release();
        return finishBeginTask(.schema, &conn, io, dom, id, res, common.wait, common.json, out, err_out);
    }

    return error.Usage;
}

// =============================================================================
// 3. `layout get | split | merge | rebalance | cancel`
// =============================================================================

fn cmdLayout(a: A, io: Io, cfg_path: []const u8, tail: []const []const u8, out: *Io.Writer, err_out: *Io.Writer) !u8 {
    if (tail.len == 0) return error.Usage;
    const action = tail[0];
    const rest = tail[1..];

    if (std.mem.eql(u8, action, "get")) {
        return runTaskGetSubcommand(.layout, a, io, cfg_path, rest, out, err_out);
    }

    if (std.mem.eql(u8, action, "cancel")) {
        return runTaskCancelSubcommand(.layout, a, io, cfg_path, rest, "layout cancel", out, err_out);
    }

    if (std.mem.eql(u8, action, "split")) {
        var common = CommonFlags{};
        var source_scope: ?u64 = null;
        var split_key_str: ?[]const u8 = null;
        var left_scope: ?u64 = null;
        var left_nodes_str: ?[]const u8 = null;
        var right_scope: ?u64 = null;
        var right_nodes_str: ?[]const u8 = null;
        var expected_str: ?[]const u8 = null;

        var idx: usize = 0;
        while (idx < rest.len) {
            if (try consumeCommonFlag(rest, &idx, &common)) continue;
            if (idx + 1 >= rest.len) return error.InvalidArguments;
            const flag = rest[idx];
            const val = rest[idx + 1];
            idx += 2;
            if (std.mem.eql(u8, flag, "--source-scope")) {
                source_scope = std.fmt.parseInt(u64, val, 10) catch return error.InvalidArguments;
            } else if (std.mem.eql(u8, flag, "--split-key")) {
                split_key_str = val;
            } else if (std.mem.eql(u8, flag, "--left-scope")) {
                left_scope = std.fmt.parseInt(u64, val, 10) catch return error.InvalidArguments;
            } else if (std.mem.eql(u8, flag, "--left-nodes")) {
                left_nodes_str = val;
            } else if (std.mem.eql(u8, flag, "--right-scope")) {
                right_scope = std.fmt.parseInt(u64, val, 10) catch return error.InvalidArguments;
            } else if (std.mem.eql(u8, flag, "--right-nodes")) {
                right_nodes_str = val;
            } else if (std.mem.eql(u8, flag, "--expected")) {
                expected_str = val;
            } else return error.UnknownFlag;
        }
        try validateAllowedCommonFlags(common, true, true);

        const src_sc = source_scope orelse return error.InvalidArguments;
        const l_sc = left_scope orelse return error.InvalidArguments;
        const r_sc = right_scope orelse return error.InvalidArguments;
        const left_nodes = try parseNodeCsv(a, left_nodes_str orelse return error.InvalidArguments, false);
        defer a.free(left_nodes);
        const right_nodes = try parseNodeCsv(a, right_nodes_str orelse return error.InvalidArguments, false);
        defer a.free(right_nodes);
        const split_key: u64 = if (split_key_str == null or std.mem.eql(u8, split_key_str.?, "mid"))
            std.math.maxInt(u64) / 2
        else
            std.fmt.parseInt(u64, split_key_str.?, 0) catch return error.InvalidArguments;

        const pre_expected = try prevalidateExpectedHex(expected_str);
        const split_op: wire.layout.Operation = .{ .split = .{
            .source_scope = src_sc,
            .split_key = split_key,
            .left_scope = l_sc,
            .left_nodes = left_nodes,
            .right_scope = r_sc,
            .right_nodes = right_nodes,
        } };
        try (wire.layout.Input{ .domain = @splat(0), .id = @splat(0), .expected = pre_expected, .operation = split_op }).validate(.begin_layout);

        if (try requireConfirmed(common, "layout split", out, err_out)) |ec| return ec;

        var conn = try ConnectedAdmin.open(a, io, cfg_path, common.timeout_ms);
        defer conn.close();
        const expected = switch (try resolveExpectedRouteRevision(&conn, io, expected_str, pre_expected, common.json, out, err_out)) {
            .rev => |r| r,
            .exited => |ec| return ec,
        };
        return submitAndAwaitLayout(&conn, io, common, expected, split_op, out, err_out);
    }

    if (std.mem.eql(u8, action, "merge")) {
        var common = CommonFlags{};
        var left_scope: ?u64 = null;
        var right_scope: ?u64 = null;
        var target_scope: ?u64 = null;
        var target_nodes_str: ?[]const u8 = null;
        var expected_str: ?[]const u8 = null;

        var idx: usize = 0;
        while (idx < rest.len) {
            if (try consumeCommonFlag(rest, &idx, &common)) continue;
            if (idx + 1 >= rest.len) return error.InvalidArguments;
            const flag = rest[idx];
            const val = rest[idx + 1];
            idx += 2;
            if (std.mem.eql(u8, flag, "--left-scope")) {
                left_scope = std.fmt.parseInt(u64, val, 10) catch return error.InvalidArguments;
            } else if (std.mem.eql(u8, flag, "--right-scope")) {
                right_scope = std.fmt.parseInt(u64, val, 10) catch return error.InvalidArguments;
            } else if (std.mem.eql(u8, flag, "--target-scope")) {
                target_scope = std.fmt.parseInt(u64, val, 10) catch return error.InvalidArguments;
            } else if (std.mem.eql(u8, flag, "--target-nodes")) {
                target_nodes_str = val;
            } else if (std.mem.eql(u8, flag, "--expected")) {
                expected_str = val;
            } else return error.UnknownFlag;
        }
        try validateAllowedCommonFlags(common, true, true);

        const l_sc = left_scope orelse return error.InvalidArguments;
        const r_sc = right_scope orelse return error.InvalidArguments;
        const t_sc = target_scope orelse return error.InvalidArguments;
        const target_nodes = try parseNodeCsv(a, target_nodes_str orelse return error.InvalidArguments, false);
        defer a.free(target_nodes);

        const pre_expected = try prevalidateExpectedHex(expected_str);
        const merge_op: wire.layout.Operation = .{ .merge = .{
            .left_scope = l_sc,
            .right_scope = r_sc,
            .target_scope = t_sc,
            .target_nodes = target_nodes,
        } };
        try (wire.layout.Input{ .domain = @splat(0), .id = @splat(0), .expected = pre_expected, .operation = merge_op }).validate(.begin_layout);

        if (try requireConfirmed(common, "layout merge", out, err_out)) |ec| return ec;

        var conn = try ConnectedAdmin.open(a, io, cfg_path, common.timeout_ms);
        defer conn.close();
        const expected = switch (try resolveExpectedRouteRevision(&conn, io, expected_str, pre_expected, common.json, out, err_out)) {
            .rev => |r| r,
            .exited => |ec| return ec,
        };
        return submitAndAwaitLayout(&conn, io, common, expected, merge_op, out, err_out);
    }

    if (std.mem.eql(u8, action, "rebalance")) {
        if (rest.len == 0) return error.InvalidArguments;
        const spec_path = rest[0];
        var common = CommonFlags{};
        var expected_str: ?[]const u8 = null;
        var idx: usize = 1;
        while (idx < rest.len) {
            if (try consumeCommonFlag(rest, &idx, &common)) continue;
            if (std.mem.eql(u8, rest[idx], "--expected")) {
                if (idx + 1 >= rest.len) return error.InvalidArguments;
                expected_str = rest[idx + 1];
                idx += 2;
                continue;
            }
            return error.UnknownFlag;
        }
        try validateAllowedCommonFlags(common, true, true);

        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const aa = arena.allocator();
        const raw = try readFileBounded(aa, io, spec_path, 4 * 1024 * 1024);
        const parsed = std.json.parseFromSlice(RebalanceSpecFile, aa, raw, .{
            .ignore_unknown_fields = false,
            .duplicate_field_behavior = .@"error",
            .allocate = .alloc_always,
        }) catch return error.InvalidLayoutSpec;
        const p_in = parsed.value.partitions orelse parsed.value.rebalance orelse return error.InvalidLayoutSpec;
        if (parsed.value.partitions != null and parsed.value.rebalance != null) return error.InvalidLayoutSpec;
        if (p_in.len == 0) return error.InvalidLayoutSpec;

        const parts = try aa.alloc(wire.layout.Partition, p_in.len);
        for (p_in, parts) |src_p, *dst_p| {
            if (src_p.nodes.len == 0) return error.InvalidNodeList;
            const nodes_copy = try aa.dupe(u64, src_p.nodes);
            try sortAndValidateNodes(nodes_copy, false);
            dst_p.* = .{ .scope = src_p.scope, .nodes = nodes_copy };
        }
        std.mem.sortUnstable(wire.layout.Partition, parts, {}, struct {
            fn less(_: void, l: wire.layout.Partition, r: wire.layout.Partition) bool {
                return l.scope < r.scope;
            }
        }.less);
        for (parts, 0..) |pt, i| {
            if (i > 0 and parts[i - 1].scope == pt.scope) return error.InvalidLayoutSpec;
        }

        if (expected_str == null and parsed.value.expected != null) {
            expected_str = parsed.value.expected;
        }
        const pre_expected = try prevalidateExpectedHex(expected_str);
        try (wire.layout.Input{ .domain = @splat(0), .id = @splat(0), .expected = pre_expected, .operation = .{ .rebalance = parts } }).validate(.begin_layout);

        if (try requireConfirmed(common, "layout rebalance", out, err_out)) |ec| return ec;

        var conn = try ConnectedAdmin.open(a, io, cfg_path, common.timeout_ms);
        defer conn.close();
        const expected = switch (try resolveExpectedRouteRevision(&conn, io, expected_str, pre_expected, common.json, out, err_out)) {
            .rev => |r| r,
            .exited => |ec| return ec,
        };
        return submitAndAwaitLayout(&conn, io, common, expected, .{ .rebalance = parts }, out, err_out);
    }

    return error.Usage;
}

fn prevalidateExpectedHex(expected_str: ?[]const u8) !?[32]u8 {
    const s = expected_str orelse return null;
    if (std.mem.eql(u8, s, "auto")) return null;
    return try decodeHexFixed(32, s);
}

const ResolvedExpected = union(enum) {
    rev: ?[32]u8,
    exited: u8,
};

fn resolveExpectedRouteRevision(
    conn: *ConnectedAdmin,
    io: Io,
    expected_str: ?[]const u8,
    pre_expected: ?[32]u8,
    json_mode: bool,
    out: *Io.Writer,
    err_out: *Io.Writer,
) !ResolvedExpected {
    const s = expected_str orelse return .{ .rev = null };
    if (std.mem.eql(u8, s, "auto")) {
        const rres = try conn.client.routesSync(null, try conn.callOptions(io));
        defer rres.release();
        return switch (rres.value()) {
            .routes => |proj| .{ .rev = proj.revision },
            .failure => |fail| .{ .exited = try reportWireFailure(fail, json_mode, out, err_out) },
            else => error.UnexpectedResult,
        };
    }
    return .{ .rev = pre_expected };
}

fn submitAndAwaitLayout(
    conn: *ConnectedAdmin,
    io: Io,
    common: CommonFlags,
    expected: ?[32]u8,
    op: wire.layout.Operation,
    out: *Io.Writer,
    err_out: *Io.Writer,
) !u8 {
    const dom = try conn.client.domain();
    const id = try resolveTaskId(io, common);
    const res = try conn.client.layoutSync(
        .begin_layout,
        .{ .domain = dom, .id = id, .expected = expected, .operation = op },
        try conn.callOptions(io),
    );
    defer res.release();
    return finishBeginTask(.layout, conn, io, dom, id, res, common.wait, common.json, out, err_out);
}

// =============================================================================
// 4. `membership get | add | remove | set`
// =============================================================================

fn cmdMembership(a: A, io: Io, cfg_path: []const u8, tail: []const []const u8, out: *Io.Writer, err_out: *Io.Writer) !u8 {
    if (tail.len == 0) return error.Usage;
    const action = tail[0];
    const rest = tail[1..];

    if (std.mem.eql(u8, action, "get")) {
        return runTaskGetSubcommand(.membership, a, io, cfg_path, rest, out, err_out);
    }

    const is_add = std.mem.eql(u8, action, "add");
    const is_rem = std.mem.eql(u8, action, "remove");
    const is_set = std.mem.eql(u8, action, "set");
    if (!is_add and !is_rem and !is_set) return error.Usage;

    var target_node: u64 = 0;
    var idx: usize = 0;
    if (is_add or is_rem) {
        if (rest.len == 0) return error.InvalidArguments;
        target_node = std.fmt.parseInt(u64, rest[0], 10) catch return error.InvalidArguments;
        if (target_node == 0) return error.InvalidArguments;
        idx = 1;
    }

    var common = CommonFlags{};
    var voters_str: ?[]const u8 = null;
    var learners_str: ?[]const u8 = null;
    var as_learner = false;

    while (idx < rest.len) {
        if (try consumeCommonFlag(rest, &idx, &common)) continue;
        if (is_add and std.mem.eql(u8, rest[idx], "--as-learner")) {
            as_learner = true;
            idx += 1;
            continue;
        }
        if (idx + 1 >= rest.len) return error.InvalidArguments;
        const flag = rest[idx];
        const val = rest[idx + 1];
        idx += 2;
        if (std.mem.eql(u8, flag, "--voters")) {
            voters_str = val;
        } else if (std.mem.eql(u8, flag, "--learners")) {
            learners_str = val;
        } else return error.UnknownFlag;
    }
    try validateAllowedCommonFlags(common, true, true);

    const base_voters = try parseNodeCsv(a, voters_str orelse return error.InvalidArguments, false);
    defer a.free(base_voters);
    const base_learners = if (learners_str) |ls| try parseNodeCsv(a, ls, true) else try a.alloc(u64, 0);
    defer a.free(base_learners);

    var final_voters: std.ArrayList(u64) = .empty;
    defer final_voters.deinit(a);
    var final_learners: std.ArrayList(u64) = .empty;
    defer final_learners.deinit(a);

    if (is_set) {
        try final_voters.appendSlice(a, base_voters);
        try final_learners.appendSlice(a, base_learners);
    } else if (is_add) {
        for (base_voters) |v| {
            if (v == target_node) return error.DuplicateNode;
            try final_voters.append(a, v);
        }
        for (base_learners) |l| {
            if (l == target_node and as_learner) return error.DuplicateNode;
            if (l != target_node) try final_learners.append(a, l);
        }
        if (as_learner) {
            try final_learners.append(a, target_node);
        } else {
            try final_voters.append(a, target_node);
        }
    } else {
        var removed = false;
        for (base_voters) |v| {
            if (v == target_node) removed = true else try final_voters.append(a, v);
        }
        for (base_learners) |l| {
            if (l == target_node) removed = true else try final_learners.append(a, l);
        }
        if (!removed or final_voters.items.len == 0) return error.InvalidNodeList;
    }

    try sortAndValidateNodes(final_voters.items, false);
    try sortAndValidateNodes(final_learners.items, true);
    for (final_learners.items) |l| {
        for (final_voters.items) |v| if (l == v) return error.DuplicateNode;
    }

    const label = if (is_add) "membership add" else if (is_rem) "membership remove" else "membership set";
    if (try requireConfirmed(common, label, out, err_out)) |ec| return ec;

    var conn = try ConnectedAdmin.open(a, io, cfg_path, common.timeout_ms);
    defer conn.close();
    const dom = try conn.client.domain();
    const id = try resolveTaskId(io, common);

    const res = try conn.client.membershipSync(
        .begin_membership,
        .{ .domain = dom, .id = id, .voters = final_voters.items, .learners = final_learners.items },
        try conn.callOptions(io),
    );
    defer res.release();
    return finishBeginTask(.membership, &conn, io, dom, id, res, common.wait, common.json, out, err_out);
}

// =============================================================================
// 5. `owner get | transfer`
// =============================================================================

fn cmdOwner(a: A, io: Io, cfg_path: []const u8, tail: []const []const u8, out: *Io.Writer, err_out: *Io.Writer) !u8 {
    if (tail.len == 0) return error.Usage;
    const action = tail[0];
    const rest = tail[1..];

    if (std.mem.eql(u8, action, "get")) {
        return runTaskGetSubcommand(.owner, a, io, cfg_path, rest, out, err_out);
    }

    if (std.mem.eql(u8, action, "transfer")) {
        var common = CommonFlags{};
        var scope: ?u64 = null;
        var node: ?u64 = null;
        var endpoint_str: ?[]const u8 = null;
        var server_name: ?[]const u8 = null;
        var expected: ?u64 = null;

        var idx: usize = 0;
        while (idx < rest.len) {
            if (try consumeCommonFlag(rest, &idx, &common)) continue;
            if (idx + 1 >= rest.len) return error.InvalidArguments;
            const flag = rest[idx];
            const val = rest[idx + 1];
            idx += 2;
            if (std.mem.eql(u8, flag, "--scope")) {
                scope = std.fmt.parseInt(u64, val, 10) catch return error.InvalidArguments;
            } else if (std.mem.eql(u8, flag, "--node")) {
                node = std.fmt.parseInt(u64, val, 10) catch return error.InvalidArguments;
            } else if (std.mem.eql(u8, flag, "--endpoint")) {
                endpoint_str = val;
            } else if (std.mem.eql(u8, flag, "--server-name")) {
                server_name = val;
            } else if (std.mem.eql(u8, flag, "--expected")) {
                expected = std.fmt.parseInt(u64, val, 10) catch return error.InvalidArguments;
            } else return error.UnknownFlag;
        }

        const sc = scope orelse return error.InvalidArguments;
        const target_nid = node orelse return error.InvalidArguments;
        if (sc == 0 or target_nid == 0) return error.InvalidArguments;
        if (expected) |exp| if (exp == 0) return error.InvalidArguments;
        if (server_name) |sn| if (sn.len == 0) return error.InvalidArguments;
        const hp = try parseHostPort(endpoint_str orelse return error.InvalidArguments);
        try validateAllowedCommonFlags(common, true, true);
        try (wire.owner.Input{
            .domain = @splat(0),
            .id = @splat(0),
            .scope = sc,
            .expected = expected,
            .target = .{ .node = target_nid, .endpoint = .{ .host = hp.host, .port = hp.port, .server_name = server_name orelse hp.host } },
        }).validate(.begin_owner);

        var conn = try ConnectedAdmin.open(a, io, cfg_path, common.timeout_ms);
        defer conn.close();
        const sname = server_name orelse conn.resolveServerName(hp.host, hp.port);
        const dom = try conn.client.domain();
        const id = try resolveTaskId(io, common);

        const res = try conn.client.ownerSync(
            .begin_owner,
            .{
                .domain = dom,
                .id = id,
                .scope = sc,
                .expected = expected,
                .target = .{
                    .node = target_nid,
                    .endpoint = .{ .host = hp.host, .port = hp.port, .server_name = sname },
                },
            },
            try conn.callOptions(io),
        );
        defer res.release();
        return finishBeginTask(.owner, &conn, io, dom, id, res, common.wait, common.json, out, err_out);
    }

    return error.Usage;
}

// =============================================================================
// 6. `ingest get | cancel`
// =============================================================================

fn cmdIngest(a: A, io: Io, cfg_path: []const u8, tail: []const []const u8, out: *Io.Writer, err_out: *Io.Writer) !u8 {
    if (tail.len == 0) return error.Usage;
    const action = tail[0];
    const rest = tail[1..];

    if (std.mem.eql(u8, action, "get")) {
        if (rest.len == 0) return error.InvalidArguments;
        const id = try decodeHexFixed(16, rest[0]);
        var common = CommonFlags{};
        var from: u64 = 0;
        var wait_items: ?u64 = null;
        var idx: usize = 1;
        while (idx < rest.len) {
            if (try consumeCommonFlag(rest, &idx, &common)) continue;
            if (idx + 1 >= rest.len) return error.InvalidArguments;
            const flag = rest[idx];
            const val = rest[idx + 1];
            idx += 2;
            if (std.mem.eql(u8, flag, "--from")) {
                from = std.fmt.parseInt(u64, val, 10) catch return error.InvalidArguments;
            } else if (std.mem.eql(u8, flag, "--wait-items")) {
                wait_items = std.fmt.parseInt(u64, val, 10) catch return error.InvalidArguments;
            } else return error.UnknownFlag;
        }
        try validateAllowedCommonFlags(common, false, false);

        var conn = try ConnectedAdmin.open(a, io, cfg_path, common.timeout_ms);
        defer conn.close();
        const res = try conn.client.ingestSync(
            .{ .get = .{ .id = id, .from = from, .wait_for_terminal = wait_items } },
            try conn.callOptions(io),
        );
        defer res.release();
        return renderIngestResultValue(res, common.json, false, out, err_out);
    }

    if (std.mem.eql(u8, action, "cancel")) {
        if (rest.len == 0) return error.InvalidArguments;
        const id = try decodeHexFixed(16, rest[0]);
        var common = CommonFlags{};
        var epoch: ?u64 = null;
        var idx: usize = 1;
        while (idx < rest.len) {
            if (try consumeCommonFlag(rest, &idx, &common)) continue;
            if (std.mem.eql(u8, rest[idx], "--epoch")) {
                if (idx + 1 >= rest.len) return error.InvalidArguments;
                epoch = std.fmt.parseInt(u64, rest[idx + 1], 10) catch return error.InvalidArguments;
                idx += 2;
                continue;
            }
            return error.UnknownFlag;
        }
        try validateAllowedCommonFlags(common, false, false);
        const ep = epoch orelse return error.InvalidArguments;
        if (try requireConfirmed(common, "ingest cancel", out, err_out)) |ec| return ec;

        var conn = try ConnectedAdmin.open(a, io, cfg_path, common.timeout_ms);
        defer conn.close();
        const res = try conn.client.ingestSync(
            .{ .cancel = .{ .id = id, .epoch = ep } },
            try conn.callOptions(io),
        );
        defer res.release();
        return renderIngestResultValue(res, common.json, true, out, err_out);
    }

    return error.Usage;
}

// =============================================================================
// 6b. `backup create | get | verify` & `restore run | get`
// =============================================================================

fn cmdBackup(a: A, io: Io, cfg_path: []const u8, tail: []const []const u8, out: *Io.Writer, err_out: *Io.Writer) !u8 {
    if (tail.len == 0) return error.Usage;
    const action = tail[0];
    const rest = tail[1..];

    if (std.mem.eql(u8, action, "get")) {
        return runTaskGetSubcommand(.backup, a, io, cfg_path, rest, out, err_out);
    }

    if (std.mem.eql(u8, action, "create")) {
        var common = CommonFlags{};
        var repo_path: ?[]const u8 = null;
        var parent_id: ?[16]u8 = null;
        var idx: usize = 0;
        while (idx < rest.len) {
            if (try consumeCommonFlag(rest, &idx, &common)) continue;
            if (idx + 1 >= rest.len) return error.InvalidArguments;
            const flag = rest[idx];
            const val = rest[idx + 1];
            idx += 2;
            if (std.mem.eql(u8, flag, "--repo")) {
                repo_path = val;
            } else if (std.mem.eql(u8, flag, "--parent")) {
                parent_id = try decodeHexFixed(16, val);
            } else return error.UnknownFlag;
        }
        try validateAllowedCommonFlags(common, true, true);
        const rp = repo_path orelse return error.InvalidArguments;
        try (wire.backup.BackupInput{
            .domain = @splat(0),
            .id = @splat(0),
            .repo_path = rp,
            .parent_backup_id = parent_id,
            .wait_terminal = common.wait,
        }).validate(.begin_backup);

        var conn = try ConnectedAdmin.open(a, io, cfg_path, common.timeout_ms);
        defer conn.close();
        const dom = try conn.client.domain();
        const id = try resolveTaskId(io, common);

        const res = try conn.client.backupSync(
            .begin_backup,
            .{
                .domain = dom,
                .id = id,
                .repo_path = rp,
                .parent_backup_id = parent_id,
                .wait_terminal = common.wait,
            },
            try conn.callOptions(io),
        );
        defer res.release();
        return finishBeginTask(.backup, &conn, io, dom, id, res, common.wait, common.json, out, err_out);
    }

    if (std.mem.eql(u8, action, "verify")) {
        var common = CommonFlags{};
        var repo_path: ?[]const u8 = null;
        var backup_id: ?[16]u8 = null;
        var idx: usize = 0;
        while (idx < rest.len) {
            if (try consumeCommonFlag(rest, &idx, &common)) continue;
            if (idx + 1 >= rest.len) return error.InvalidArguments;
            const flag = rest[idx];
            const val = rest[idx + 1];
            idx += 2;
            if (std.mem.eql(u8, flag, "--repo")) {
                repo_path = val;
            } else if (std.mem.eql(u8, flag, "--backup-id")) {
                backup_id = try decodeHexFixed(16, val);
            } else return error.UnknownFlag;
        }
        try validateAllowedCommonFlags(common, false, false);
        const rp = repo_path orelse return error.InvalidArguments;
        try (wire.backup.VerifyInput{
            .domain = @splat(0),
            .repo_path = rp,
            .backup_id = backup_id,
        }).validate();

        var conn = try ConnectedAdmin.open(a, io, cfg_path, common.timeout_ms);
        defer conn.close();
        const dom = try conn.client.domain();
        const res = try conn.client.verifyBackupSync(
            .{ .domain = dom, .repo_path = rp, .backup_id = backup_id },
            try conn.callOptions(io),
        );
        defer res.release();
        switch (res.value()) {
            .failure => |fail| return reportWireFailure(fail, common.json, out, err_out),
            .verify_backup => |vres| {
                var bid_hex: [32]u8 = undefined;
                _ = encodeHexBuf(&bid_hex, &vres.backup_id);
                if (common.json) {
                    try std.json.Stringify.value(.{
                        .ok = vres.valid,
                        .valid = vres.valid,
                        .backup_id = &bid_hex,
                        .backup_ts = vres.backup_ts,
                        .shards = vres.shards,
                        .verified_blobs = vres.verified_blobs,
                        .verified_bytes = vres.verified_bytes,
                        .message = vres.message,
                    }, .{}, out);
                    try out.writeByte('\n');
                } else {
                    try out.print(
                        "backup verify valid={s} backup_id={s} backup_ts={d} shards={d} blobs={d} bytes={d} msg={s}\n",
                        .{
                            if (vres.valid) "true" else "false",
                            &bid_hex,
                            vres.backup_ts,
                            vres.shards,
                            vres.verified_blobs,
                            vres.verified_bytes,
                            vres.message,
                        },
                    );
                }
                if (!vres.valid) {
                    try err_out.print("backup verification failed: {s}\n", .{vres.message});
                    return ExitCode.rejected;
                }
                return ExitCode.ok;
            },
            else => return error.UnexpectedResult,
        }
    }

    return error.Usage;
}

fn cmdRestore(a: A, io: Io, cfg_path: []const u8, tail: []const []const u8, out: *Io.Writer, err_out: *Io.Writer) !u8 {
    if (tail.len == 0) return error.Usage;
    const action = tail[0];
    const rest = tail[1..];

    if (std.mem.eql(u8, action, "get")) {
        return runTaskGetSubcommand(.restore, a, io, cfg_path, rest, out, err_out);
    }

    if (std.mem.eql(u8, action, "run")) {
        var common = CommonFlags{};
        var repo_path: ?[]const u8 = null;
        var backup_id: ?[16]u8 = null;
        var kinds_list: std.ArrayList([]const u8) = .empty;
        defer kinds_list.deinit(a);

        var idx: usize = 0;
        while (idx < rest.len) {
            if (try consumeCommonFlag(rest, &idx, &common)) continue;
            if (idx + 1 >= rest.len) return error.InvalidArguments;
            const flag = rest[idx];
            const val = rest[idx + 1];
            idx += 2;
            if (std.mem.eql(u8, flag, "--repo")) {
                repo_path = val;
            } else if (std.mem.eql(u8, flag, "--backup-id")) {
                backup_id = try decodeHexFixed(16, val);
            } else if (std.mem.eql(u8, flag, "--kind") or std.mem.eql(u8, flag, "--kinds")) {
                if (val.len == 0) return error.InvalidRestoreRequest;
                var kit = std.mem.splitScalar(u8, val, ',');
                while (kit.next()) |part| {
                    const trimmed = std.mem.trim(u8, part, " \t");
                    if (trimmed.len == 0) return error.InvalidRestoreRequest;
                    try kinds_list.append(a, trimmed);
                }
            } else return error.UnknownFlag;
        }
        try validateAllowedCommonFlags(common, true, true);
        const rp = repo_path orelse return error.InvalidArguments;
        try (wire.backup.RestoreInput{
            .domain = @splat(0),
            .id = @splat(0),
            .repo_path = rp,
            .backup_id = backup_id,
            .kinds = kinds_list.items,
            .wait_terminal = common.wait,
        }).validate(.begin_restore);
        if (try requireConfirmed(common, "restore run", out, err_out)) |ec| return ec;

        var conn = try ConnectedAdmin.open(a, io, cfg_path, common.timeout_ms);
        defer conn.close();
        const dom = try conn.client.domain();
        const id = try resolveTaskId(io, common);

        const res = try conn.client.restoreSync(
            .begin_restore,
            .{
                .domain = dom,
                .id = id,
                .repo_path = rp,
                .backup_id = backup_id,
                .kinds = kinds_list.items,
                .wait_terminal = common.wait,
            },
            try conn.callOptions(io),
        );
        defer res.release();
        return finishBeginTask(.restore, &conn, io, dom, id, res, common.wait, common.json, out, err_out);
    }

    return error.Usage;
}

// =============================================================================
// 6c. `by-query delete|update|get|cancel` & `encryption rotate` (`ZS-297`)
// =============================================================================

fn cmdByQuery(a: A, io: Io, cfg_path: []const u8, tail: []const []const u8, out: *Io.Writer, err_out: *Io.Writer) !u8 {
    if (tail.len == 0) return error.Usage;
    const action = tail[0];
    const rest = tail[1..];

    if (std.mem.eql(u8, action, "get")) {
        return runTaskGetSubcommand(.by_query, a, io, cfg_path, rest, out, err_out);
    }

    if (std.mem.eql(u8, action, "cancel")) {
        return runTaskCancelSubcommand(.by_query, a, io, cfg_path, rest, "by-query cancel", out, err_out);
    }

    if (std.mem.eql(u8, action, "delete") or std.mem.eql(u8, action, "update")) {
        const is_update = std.mem.eql(u8, action, "update");
        if (rest.len == 0) return error.InvalidArguments;
        const spec_path = rest[0];
        var common = CommonFlags{};
        var idx: usize = 1;
        while (idx < rest.len) {
            if (try consumeCommonFlag(rest, &idx, &common)) continue;
            return error.UnknownFlag;
        }
        try validateAllowedCommonFlags(common, true, true);

        const raw = try readFileBounded(a, io, spec_path, 4 * 1024 * 1024);
        defer a.free(raw);
        // Pre-validate spec JSON using canonical `sdk.dsl` BEFORE confirmation or network connect.
        var pre_parsed = try sdk.dsl.parseByQueryRequest(a, @splat(0), @splat(0), is_update, raw, null);
        defer pre_parsed.deinit();
        if (common.explicit_id != null and pre_parsed.explicit_id != null and
            !std.mem.eql(u8, &common.explicit_id.?, &pre_parsed.explicit_id.?))
        {
            return error.InvalidByQuerySpec;
        }

        if (try requireConfirmed(common, if (is_update) "by-query update" else "by-query delete", out, err_out)) |ec| return ec;

        var conn = try ConnectedAdmin.open(a, io, cfg_path, common.timeout_ms);
        defer conn.close();
        const dom = try conn.client.domain();
        if (common.explicit_id == null) common.explicit_id = pre_parsed.explicit_id;
        const id = try resolveTaskId(io, common);

        const vlimits_opt: ?wire.values.Limits = if (is_update) conn.client.defaultValueLimits() else null;
        var built = try sdk.dsl.parseByQueryRequest(a, dom, id, is_update, raw, vlimits_opt);
        defer built.deinit();
        built.input.wait_terminal = built.input.wait_terminal or common.wait;

        const method: wire.types.Method = if (is_update) .begin_update_by_query else .begin_delete_by_query;
        const res = try conn.client.byQuerySync(method, built.input, try conn.callOptions(io));
        defer res.release();

        return finishBeginTask(.by_query, &conn, io, dom, id, res, built.input.wait_terminal, common.json, out, err_out);
    }

    return error.Usage;
}

fn cmdEncryption(a: A, io: Io, cfg_path: []const u8, tail: []const []const u8, out: *Io.Writer, err_out: *Io.Writer) !u8 {
    if (tail.len == 0) return error.Usage;
    const action = tail[0];
    const rest = tail[1..];

    if (std.mem.eql(u8, action, "rotate")) {
        var common = CommonFlags{};
        var cipher_alg: ?[]const u8 = null;
        var idx: usize = 0;
        while (idx < rest.len) {
            if (try consumeCommonFlag(rest, &idx, &common)) continue;
            if (idx + 1 >= rest.len) return error.InvalidArguments;
            const flag = rest[idx];
            const val = rest[idx + 1];
            idx += 2;
            if (std.mem.eql(u8, flag, "--cipher") or std.mem.eql(u8, flag, "--algorithm")) {
                cipher_alg = val;
            } else return error.UnknownFlag;
        }
        try validateAllowedCommonFlags(common, false, false);
        try (wire.lifecycle.RotateKeyInput{ .domain = @splat(0), .algorithm = cipher_alg }).validate();
        if (try requireConfirmed(common, "encryption rotate", out, err_out)) |ec| return ec;

        var conn = try ConnectedAdmin.open(a, io, cfg_path, common.timeout_ms);
        defer conn.close();
        const dom = try conn.client.domain();
        const res = try conn.client.rotateEncryptionKeySync(.{ .domain = dom, .algorithm = cipher_alg }, try conn.callOptions(io));
        defer res.release();
        return switch (res.value()) {
            .failure => |fail| reportWireFailure(fail, common.json, out, err_out),
            .rotate_key => |rk| blk: {
                if (common.json) {
                    try std.json.Stringify.value(.{
                        .ok = true,
                        .active_key_id = rk.active_key_id,
                        .keyring_revision = rk.keyring_revision,
                        .historical_keys = rk.historical_keys,
                        .algorithm = rk.algorithm,
                    }, .{}, out);
                    try out.writeByte('\n');
                } else {
                    try out.print(
                        "encryption rotated active_key_id={d} keyring_revision={d} historical_keys={d} algorithm={s}\n",
                        .{ rk.active_key_id, rk.keyring_revision, rk.historical_keys, rk.algorithm },
                    );
                }
                break :blk ExitCode.ok;
            },
            else => error.UnexpectedResult,
        };
    }

    return error.Usage;
}

// =============================================================================
// 7. Strict Parsing & Hex Helpers
// =============================================================================

fn parseNodeCsv(a: A, raw: []const u8, allow_empty: bool) ![]u64 {
    const trimmed = std.mem.trim(u8, raw, " \t");
    if (trimmed.len == 0) {
        if (allow_empty) return a.alloc(u64, 0);
        return error.InvalidNodeList;
    }
    var list: std.ArrayList(u64) = .empty;
    errdefer list.deinit(a);
    var it = std.mem.splitScalar(u8, trimmed, ',');
    while (it.next()) |part| {
        const s = std.mem.trim(u8, part, " \t");
        if (s.len == 0) return error.InvalidNodeList;
        const nid = std.fmt.parseInt(u64, s, 10) catch return error.InvalidNodeList;
        if (nid == 0) return error.InvalidNodeList;
        try list.append(a, nid);
    }
    const owned = try list.toOwnedSlice(a);
    errdefer a.free(owned);
    try sortAndValidateNodes(owned, allow_empty);
    return owned;
}

fn sortAndValidateNodes(nodes: []u64, allow_empty: bool) !void {
    if (!allow_empty and nodes.len == 0) return error.InvalidNodeList;
    std.mem.sortUnstable(u64, nodes, {}, std.sort.asc(u64));
    for (nodes, 0..) |nid, idx| {
        if (nid == 0) return error.InvalidNodeList;
        if (idx > 0 and nodes[idx - 1] == nid) return error.DuplicateNode;
    }
}

fn parseHostPort(raw: []const u8) !struct { host: []const u8, port: u16 } {
    const hp = sdk.parseHostPort(raw) catch return error.InvalidEndpoint;
    if (hp.port == 0) return error.InvalidEndpoint;
    return .{ .host = hp.host, .port = hp.port };
}

pub const decodeHexFixed = sdk.json_fmt.decodeHexFixed;
pub const encodeHexBuf = sdk.json_fmt.encodeHexBuf;

