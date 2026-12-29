//! Control-Plane Management API (`/v1/admin/{schema,layout,membership,owner}`)
//! JSON codecs and `sdk.Request` builders for `burnish-http` (`ZS-293`).
//!
//! Boundary Invariants:
//! - Strictly consumes `std` and `burnish_client` (zero `src/core/` or `src/product/`).
//! - Enforces iterative `max_json_depth`, `.duplicate_field_behavior = .@"error"`, and strict
//!   unknown-field rejection on every administrative JSON body and query string.
const std = @import("std");
const A = std.mem.Allocator;
const sdk = @import("sdk_client.zig").sdk;
const wire = sdk.protocol;
const json_out = @import("json_out.zig");

pub const Resource = enum {
    schema,
    layout,
    membership,
    owner,
    backup,
    restore,
};

pub const ParsedAdminRoute = union(enum) {
    begin: Resource,
    cancel_post: Resource, // `POST /v1/admin/{schema|layout}/cancel`
    verify_backup, // `POST /v1/admin/backup/verify`
    rotate_encryption, // `POST /v1/admin/encryption/rotate`
    by_id: struct {
        resource: Resource,
        id_hex: []const u8,
    },
};

pub fn matchRoute(path: []const u8) ?ParsedAdminRoute {
    if (!std.mem.startsWith(u8, path, "/v1/admin/")) return null;
    const rest = path["/v1/admin/".len..];
    if (rest.len == 0) return null;
    if (std.mem.eql(u8, rest, "encryption/rotate")) return .rotate_encryption;

    const slash = std.mem.indexOfScalar(u8, rest, '/');
    const res_name = if (slash) |s| rest[0..s] else rest;
    const resource: Resource = if (std.mem.eql(u8, res_name, "schema"))
        .schema
    else if (std.mem.eql(u8, res_name, "layout"))
        .layout
    else if (std.mem.eql(u8, res_name, "membership"))
        .membership
    else if (std.mem.eql(u8, res_name, "owner"))
        .owner
    else if (std.mem.eql(u8, res_name, "backup"))
        .backup
    else if (std.mem.eql(u8, res_name, "restore"))
        .restore
    else
        return null;

    if (slash == null) return .{ .begin = resource };
    const sub = rest[slash.? + 1 ..];
    if (sub.len == 0 or std.mem.indexOfScalar(u8, sub, '/') != null) return null;
    if (std.mem.eql(u8, sub, "cancel")) {
        if (resource == .schema or resource == .layout) {
            return .{ .cancel_post = resource };
        }
        return null;
    }
    if (resource == .backup and std.mem.eql(u8, sub, "verify")) {
        return .verify_backup;
    }
    return .{ .by_id = .{ .resource = resource, .id_hex = sub } };
}

pub fn parseAdminGetQuery(query: []const u8) !bool {
    if (query.len == 0) return false;
    var saw_wait = false;
    var wait_terminal = false;
    var it = std.mem.splitScalar(u8, query, '&');
    while (it.next()) |pair| {
        const eq = std.mem.indexOfScalar(u8, pair, '=') orelse return error.InvalidQueryParam;
        const k = pair[0..eq];
        const v = pair[eq + 1 ..];
        if (std.mem.eql(u8, k, "wait_terminal")) {
            if (saw_wait) return error.InvalidQueryParam;
            saw_wait = true;
            if (std.mem.eql(u8, v, "true") or std.mem.eql(u8, v, "1")) {
                wait_terminal = true;
            } else if (std.mem.eql(u8, v, "false") or std.mem.eql(u8, v, "0")) {
                wait_terminal = false;
            } else {
                return error.InvalidQueryParam;
            }
        } else {
            return error.InvalidQueryParam;
        }
    }
    return wait_terminal;
}

pub fn resolveTaskId(io: std.Io, json_id_val: ?std.json.Value, hdr_key: ?[]const u8) !struct { id: [16]u8, explicit: bool } {
    var hdr_id_opt: ?[16]u8 = null;
    if (hdr_key) |hk| {
        hdr_id_opt = json_out.decodeHexFixed(16, hk) catch return error.InvalidTaskId;
    }
    var body_id_opt: ?[16]u8 = null;
    if (json_id_val) |iv| {
        if (iv != .string) return error.InvalidTaskId;
        body_id_opt = json_out.decodeHexFixed(16, iv.string) catch return error.InvalidTaskId;
    }
    if (hdr_id_opt) |hid| {
        if (body_id_opt) |bid| {
            if (!std.mem.eql(u8, &hid, &bid)) return error.ConflictingTaskId;
        }
        return .{ .id = hid, .explicit = true };
    }
    if (body_id_opt) |bid| {
        return .{ .id = bid, .explicit = true };
    }
    var generated: [16]u8 = undefined;
    io.randomSecure(&generated) catch return error.RngFailed;
    return .{ .id = generated, .explicit = false };
}

pub fn parseCancelBody(a: A, body: []const u8, hdr_key: ?[]const u8) ![16]u8 {
    if (body.len == 0) return error.MissingBody;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const parsed_val = try json_out.parseStrictValueBorrowed(arena.allocator(), body);
    if (parsed_val != .object) return error.InvalidJson;
    const o = parsed_val.object;
    try json_out.checkAllowedKeys(o, &.{"id"});
    const iv = o.get("id") orelse return error.MissingTaskId;
    if (iv != .string) return error.InvalidTaskId;
    const bid = json_out.decodeHexFixed(16, iv.string) catch return error.InvalidTaskId;
    if (hdr_key) |hk| {
        const hid = json_out.decodeHexFixed(16, hk) catch return error.InvalidTaskId;
        if (!std.mem.eql(u8, &hid, &bid)) return error.ConflictingTaskId;
    }
    return bid;
}

fn parseSortedNodeArray(a: A, val: std.json.Value, allow_empty: bool) ![]u64 {
    if (val != .array) return error.InvalidNodes;
    if (!allow_empty and val.array.items.len == 0) return error.InvalidNodes;
    const out = try a.alloc(u64, val.array.items.len);
    errdefer a.free(out);
    for (val.array.items, 0..) |item, idx| {
        const nid = json_out.jsonToUnsigned(u64, item) catch return error.InvalidNodes;
        if (nid == 0) return error.InvalidNodes;
        out[idx] = nid;
    }
    std.mem.sortUnstable(u64, out, {}, std.sort.asc(u64));
    for (out, 0..) |nid, idx| {
        if (idx > 0 and out[idx - 1] == nid) return error.DuplicateNode;
    }
    return out;
}

pub const BuiltAdminCall = struct {
    request: *sdk.Request,
    id_hex: [32]u8,
};

pub fn buildBeginSchema(a: A, io: std.Io, client: *sdk.Client, domain: [16]u8, hdr_key: ?[]const u8, body: []const u8) !BuiltAdminCall {
    if (body.len == 0) return error.MissingBody;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const parsed_val = try json_out.parseStrictValueBorrowed(arena.allocator(), body);
    if (parsed_val != .object) return error.InvalidJson;
    const o = parsed_val.object;
    try json_out.checkAllowedKeys(o, &.{ "id", "definition_hex" });

    const id = (try resolveTaskId(io, o.get("id"), hdr_key)).id;
    const def_v = o.get("definition_hex") orelse return error.MissingDefinition;
    if (def_v != .string or def_v.string.len == 0) return error.InvalidDefinition;
    const def_bytes = json_out.decodeHexAlloc(a, def_v.string) catch return error.InvalidDefinition;
    defer a.free(def_bytes);
    if (def_bytes.len == 0) return error.InvalidDefinition;

    const req = try sdk.Request.schema(
        client.environment(),
        .begin_schema,
        .{ .domain = domain, .id = id, .definition = def_bytes },
        client.defaultInputLimit(),
    );
    var id_hex: [32]u8 = undefined;
    _ = json_out.encodeHexBuf(&id_hex, &id);
    return .{ .request = req, .id_hex = id_hex };
}

pub fn buildBeginLayout(a: A, io: std.Io, client: *sdk.Client, domain: [16]u8, hdr_key: ?[]const u8, body: []const u8) !BuiltAdminCall {
    if (body.len == 0) return error.MissingBody;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();

    const parsed_val = try json_out.parseStrictValueBorrowed(aa, body);
    if (parsed_val != .object) return error.InvalidJson;
    const o = parsed_val.object;
    try json_out.checkAllowedKeys(o, &.{ "id", "expected", "rebalance", "split", "merge" });

    const id = (try resolveTaskId(io, o.get("id"), hdr_key)).id;
    const expected: ?[32]u8 = if (o.get("expected")) |ev| blk: {
        if (ev == .null) break :blk null;
        if (ev != .string) return error.InvalidExpectedRevision;
        break :blk json_out.decodeHexFixed(32, ev.string) catch return error.InvalidExpectedRevision;
    } else null;

    const has_reb = o.get("rebalance") != null;
    const has_spl = o.get("split") != null;
    const has_mrg = o.get("merge") != null;
    if (@as(u8, @intFromBool(has_reb)) + @as(u8, @intFromBool(has_spl)) + @as(u8, @intFromBool(has_mrg)) != 1) {
        return error.InvalidLayoutOperation;
    }

    const op: wire.layout.Operation = if (o.get("rebalance")) |rv| blk_r: {
        if (rv != .array or rv.array.items.len == 0) return error.InvalidLayoutOperation;
        const parts = try aa.alloc(wire.layout.Partition, rv.array.items.len);
        for (rv.array.items, 0..) |item, idx| {
            if (item != .object) return error.InvalidLayoutOperation;
            const po = item.object;
            try json_out.checkAllowedKeys(po, &.{ "scope", "nodes" });
            const scope = json_out.jsonToUnsigned(u64, po.get("scope") orelse return error.InvalidLayoutOperation) catch return error.InvalidLayoutOperation;
            const nodes = try parseSortedNodeArray(aa, po.get("nodes") orelse return error.InvalidLayoutOperation, false);
            parts[idx] = .{ .scope = scope, .nodes = nodes };
        }
        std.mem.sortUnstable(wire.layout.Partition, parts, {}, struct {
            fn less(_: void, lhs: wire.layout.Partition, rhs: wire.layout.Partition) bool {
                return lhs.scope < rhs.scope;
            }
        }.less);
        break :blk_r .{ .rebalance = parts };
    } else if (o.get("split")) |sv| blk_s: {
        if (sv != .object) return error.InvalidLayoutOperation;
        const so = sv.object;
        try json_out.checkAllowedKeys(so, &.{ "source_scope", "split_key", "left_scope", "left_nodes", "right_scope", "right_nodes" });
        const source_scope = json_out.jsonToUnsigned(u64, so.get("source_scope") orelse return error.InvalidLayoutOperation) catch return error.InvalidLayoutOperation;
        const split_key = json_out.jsonToUnsigned(u64, so.get("split_key") orelse return error.InvalidLayoutOperation) catch return error.InvalidLayoutOperation;
        const left_scope = json_out.jsonToUnsigned(u64, so.get("left_scope") orelse return error.InvalidLayoutOperation) catch return error.InvalidLayoutOperation;
        const left_nodes = try parseSortedNodeArray(aa, so.get("left_nodes") orelse return error.InvalidLayoutOperation, false);
        const right_scope = json_out.jsonToUnsigned(u64, so.get("right_scope") orelse return error.InvalidLayoutOperation) catch return error.InvalidLayoutOperation;
        const right_nodes = try parseSortedNodeArray(aa, so.get("right_nodes") orelse return error.InvalidLayoutOperation, false);
        break :blk_s .{ .split = .{
            .source_scope = source_scope,
            .split_key = split_key,
            .left_scope = left_scope,
            .left_nodes = left_nodes,
            .right_scope = right_scope,
            .right_nodes = right_nodes,
        } };
    } else blk_m: {
        const mv = o.get("merge").?;
        if (mv != .object) return error.InvalidLayoutOperation;
        const mo = mv.object;
        try json_out.checkAllowedKeys(mo, &.{ "left_scope", "right_scope", "target_scope", "target_nodes" });
        const left_scope = json_out.jsonToUnsigned(u64, mo.get("left_scope") orelse return error.InvalidLayoutOperation) catch return error.InvalidLayoutOperation;
        const right_scope = json_out.jsonToUnsigned(u64, mo.get("right_scope") orelse return error.InvalidLayoutOperation) catch return error.InvalidLayoutOperation;
        const target_scope = json_out.jsonToUnsigned(u64, mo.get("target_scope") orelse return error.InvalidLayoutOperation) catch return error.InvalidLayoutOperation;
        const target_nodes = try parseSortedNodeArray(aa, mo.get("target_nodes") orelse return error.InvalidLayoutOperation, false);
        break :blk_m .{ .merge = .{
            .left_scope = left_scope,
            .right_scope = right_scope,
            .target_scope = target_scope,
            .target_nodes = target_nodes,
        } };
    };

    const req = try sdk.Request.layout(
        client.environment(),
        .begin_layout,
        .{ .domain = domain, .id = id, .expected = expected, .operation = op },
        client.defaultInputLimit(),
    );
    var id_hex: [32]u8 = undefined;
    _ = json_out.encodeHexBuf(&id_hex, &id);
    return .{ .request = req, .id_hex = id_hex };
}

pub fn buildBeginMembership(a: A, io: std.Io, client: *sdk.Client, domain: [16]u8, hdr_key: ?[]const u8, body: []const u8) !BuiltAdminCall {
    if (body.len == 0) return error.MissingBody;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();

    const parsed_val = try json_out.parseStrictValueBorrowed(aa, body);
    if (parsed_val != .object) return error.InvalidJson;
    const o = parsed_val.object;
    try json_out.checkAllowedKeys(o, &.{ "id", "voters", "learners" });

    const id = (try resolveTaskId(io, o.get("id"), hdr_key)).id;
    const voters = try parseSortedNodeArray(aa, o.get("voters") orelse return error.MissingVoters, false);
    const learners: []const u64 = if (o.get("learners")) |lv| try parseSortedNodeArray(aa, lv, true) else &.{};

    const req = try sdk.Request.membership(
        client.environment(),
        .begin_membership,
        .{ .domain = domain, .id = id, .voters = voters, .learners = learners },
        client.defaultInputLimit(),
    );
    var id_hex: [32]u8 = undefined;
    _ = json_out.encodeHexBuf(&id_hex, &id);
    return .{ .request = req, .id_hex = id_hex };
}

pub fn buildBeginOwner(a: A, io: std.Io, client: *sdk.Client, domain: [16]u8, hdr_key: ?[]const u8, body: []const u8) !BuiltAdminCall {
    if (body.len == 0) return error.MissingBody;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const parsed_val = try json_out.parseStrictValueBorrowed(arena.allocator(), body);
    if (parsed_val != .object) return error.InvalidJson;
    const o = parsed_val.object;
    try json_out.checkAllowedKeys(o, &.{ "id", "scope", "expected", "target" });

    const id = (try resolveTaskId(io, o.get("id"), hdr_key)).id;
    const scope = json_out.jsonToUnsigned(u64, o.get("scope") orelse return error.MissingScope) catch return error.InvalidScope;
    const expected: ?u64 = if (o.get("expected")) |ev| blk: {
        if (ev == .null) break :blk null;
        break :blk json_out.jsonToUnsigned(u64, ev) catch return error.InvalidExpectedOwner;
    } else null;

    const tv = o.get("target") orelse return error.MissingTarget;
    if (tv != .object) return error.InvalidTarget;
    const to = tv.object;
    try json_out.checkAllowedKeys(to, &.{ "node", "host", "port", "server_name" });
    const node = json_out.jsonToUnsigned(u64, to.get("node") orelse return error.InvalidTarget) catch return error.InvalidTarget;
    const host_v = to.get("host") orelse return error.InvalidTarget;
    if (host_v != .string or host_v.string.len == 0) return error.InvalidTarget;
    const port = json_out.jsonToUnsigned(u16, to.get("port") orelse return error.InvalidTarget) catch return error.InvalidTarget;
    const server_name: []const u8 = if (to.get("server_name")) |sn| blk: {
        if (sn == .null) break :blk host_v.string;
        if (sn != .string or sn.string.len == 0) return error.InvalidTarget;
        break :blk sn.string;
    } else host_v.string;

    const req = try sdk.Request.handoff(
        client.environment(),
        .begin_owner,
        .{
            .domain = domain,
            .id = id,
            .scope = scope,
            .expected = expected,
            .target = .{
                .node = node,
                .endpoint = .{
                    .host = host_v.string,
                    .port = port,
                    .server_name = server_name,
                },
            },
        },
        client.defaultInputLimit(),
    );
    var id_hex: [32]u8 = undefined;
    _ = json_out.encodeHexBuf(&id_hex, &id);
    return .{ .request = req, .id_hex = id_hex };
}

pub fn buildBeginBackup(a: A, io: std.Io, client: *sdk.Client, domain: [16]u8, hdr_key: ?[]const u8, body: []const u8) !BuiltAdminCall {
    if (body.len == 0) return error.MissingBody;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const parsed_val = try json_out.parseStrictValueBorrowed(arena.allocator(), body);
    if (parsed_val != .object) return error.InvalidJson;
    const o = parsed_val.object;
    try json_out.checkAllowedKeys(o, &.{ "id", "repo_path", "parent_backup_id", "wait_terminal" });

    const id = (try resolveTaskId(io, o.get("id"), hdr_key)).id;
    const rp_v = o.get("repo_path") orelse return error.MissingRepoPath;
    if (rp_v != .string or rp_v.string.len == 0) return error.InvalidRepoPath;

    const parent_id: ?[16]u8 = if (o.get("parent_backup_id")) |pv| blk: {
        if (pv == .null) break :blk null;
        if (pv != .string) return error.InvalidParentBackupId;
        break :blk json_out.decodeHexFixed(16, pv.string) catch return error.InvalidParentBackupId;
    } else null;

    const wait_terminal: bool = if (o.get("wait_terminal")) |wv| blk: {
        if (wv != .bool) return error.InvalidWaitTerminal;
        break :blk wv.bool;
    } else false;

    const req = try sdk.Request.backup(
        client.environment(),
        .begin_backup,
        .{
            .domain = domain,
            .id = id,
            .repo_path = rp_v.string,
            .parent_backup_id = parent_id,
            .wait_terminal = wait_terminal,
        },
        client.defaultInputLimit(),
    );
    var id_hex: [32]u8 = undefined;
    _ = json_out.encodeHexBuf(&id_hex, &id);
    return .{ .request = req, .id_hex = id_hex };
}

pub fn buildVerifyBackup(a: A, client: *sdk.Client, domain: [16]u8, body: []const u8) !*sdk.Request {
    if (body.len == 0) return error.MissingBody;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const parsed_val = try json_out.parseStrictValueBorrowed(arena.allocator(), body);
    if (parsed_val != .object) return error.InvalidJson;
    const o = parsed_val.object;
    try json_out.checkAllowedKeys(o, &.{ "repo_path", "backup_id" });

    const rp_v = o.get("repo_path") orelse return error.MissingRepoPath;
    if (rp_v != .string or rp_v.string.len == 0) return error.InvalidRepoPath;
    const bid: ?[16]u8 = if (o.get("backup_id")) |bv| blk: {
        if (bv == .null) break :blk null;
        if (bv != .string) return error.InvalidBackupId;
        break :blk json_out.decodeHexFixed(16, bv.string) catch return error.InvalidBackupId;
    } else null;

    return sdk.Request.verifyBackup(
        client.environment(),
        .{
            .domain = domain,
            .repo_path = rp_v.string,
            .backup_id = bid,
        },
        client.defaultInputLimit(),
    );
}

pub fn buildBeginRestore(a: A, io: std.Io, client: *sdk.Client, domain: [16]u8, hdr_key: ?[]const u8, body: []const u8) !BuiltAdminCall {
    if (body.len == 0) return error.MissingBody;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const parsed_val = try json_out.parseStrictValueBorrowed(arena.allocator(), body);
    if (parsed_val != .object) return error.InvalidJson;
    const o = parsed_val.object;
    try json_out.checkAllowedKeys(o, &.{ "id", "repo_path", "backup_id", "kinds", "wait_terminal" });

    const id = (try resolveTaskId(io, o.get("id"), hdr_key)).id;
    const rp_v = o.get("repo_path") orelse return error.MissingRepoPath;
    if (rp_v != .string or rp_v.string.len == 0) return error.InvalidRepoPath;

    const bid: ?[16]u8 = if (o.get("backup_id")) |bv| blk: {
        if (bv == .null) break :blk null;
        if (bv != .string) return error.InvalidBackupId;
        break :blk json_out.decodeHexFixed(16, bv.string) catch return error.InvalidBackupId;
    } else null;

    var kinds_list: std.ArrayList([]const u8) = .empty;
    defer kinds_list.deinit(a);
    if (o.get("kinds")) |kv| {
        if (kv != .null) {
            if (kv != .array) return error.InvalidKinds;
            for (kv.array.items) |item| {
                if (item != .string or item.string.len == 0) return error.InvalidKinds;
                try kinds_list.append(a, item.string);
            }
        }
    }

    const wait_terminal: bool = if (o.get("wait_terminal")) |wv| blk: {
        if (wv != .bool) return error.InvalidWaitTerminal;
        break :blk wv.bool;
    } else false;

    const req = try sdk.Request.restore(
        client.environment(),
        .begin_restore,
        .{
            .domain = domain,
            .id = id,
            .repo_path = rp_v.string,
            .backup_id = bid,
            .kinds = kinds_list.items,
            .wait_terminal = wait_terminal,
        },
        client.defaultInputLimit(),
    );
    var id_hex: [32]u8 = undefined;
    _ = json_out.encodeHexBuf(&id_hex, &id);
    return .{ .request = req, .id_hex = id_hex };
}

pub fn buildRotateEncryptionKey(a: A, client: *sdk.Client, domain: [16]u8, body: []const u8) !*sdk.Request {
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    var alg: ?[]const u8 = null;
    if (body.len != 0) {
        const parsed_val = try json_out.parseStrictValueBorrowed(arena.allocator(), body);
        if (parsed_val != .object) return error.InvalidJson;
        const o = parsed_val.object;
        try json_out.checkAllowedKeys(o, &.{"algorithm"});
        if (o.get("algorithm")) |av| {
            if (av != .null) {
                if (av != .string or av.string.len == 0) return error.InvalidCipherAlgorithm;
                alg = av.string;
            }
        }
    }
    return sdk.Request.rotateEncryptionKey(
        client.environment(),
        .{ .domain = domain, .algorithm = alg },
        client.defaultInputLimit(),
    );
}

test "GA-HTTP-1 admin route matching, query parsing, and JSON serialization" {
    const a = std.testing.allocator;

    try std.testing.expectEqual(ParsedAdminRoute{ .begin = .schema }, matchRoute("/v1/admin/schema").?);
    try std.testing.expectEqual(ParsedAdminRoute{ .rotate_encryption = {} }, matchRoute("/v1/admin/encryption/rotate").?);
    try std.testing.expectEqual(ParsedAdminRoute{ .begin = .backup }, matchRoute("/v1/admin/backup").?);
    try std.testing.expectEqual(ParsedAdminRoute{ .verify_backup = {} }, matchRoute("/v1/admin/backup/verify").?);
    try std.testing.expectEqual(ParsedAdminRoute{ .begin = .restore }, matchRoute("/v1/admin/restore").?);
    try std.testing.expectEqual(ParsedAdminRoute{ .cancel_post = .layout }, matchRoute("/v1/admin/layout/cancel").?);
    try std.testing.expect(matchRoute("/v1/admin/membership/cancel") == null);
    try std.testing.expect(matchRoute("/v1/admin/backup/cancel") == null);
    const by_id = matchRoute("/v1/admin/owner/00112233445566778899aabbccddeeff").?;
    try std.testing.expectEqual(Resource.owner, by_id.by_id.resource);
    try std.testing.expectEqualStrings("00112233445566778899aabbccddeeff", by_id.by_id.id_hex);
    const b_by_id = matchRoute("/v1/admin/backup/00112233445566778899aabbccddeeff").?;
    try std.testing.expectEqual(Resource.backup, b_by_id.by_id.resource);
    const r_by_id = matchRoute("/v1/admin/restore/00112233445566778899aabbccddeeff").?;
    try std.testing.expectEqual(Resource.restore, r_by_id.by_id.resource);

    try std.testing.expectEqual(false, try parseAdminGetQuery(""));
    try std.testing.expectEqual(true, try parseAdminGetQuery("wait_terminal=true"));
    try std.testing.expectEqual(false, try parseAdminGetQuery("wait_terminal=0"));
    try std.testing.expectError(error.InvalidQueryParam, parseAdminGetQuery("wait_terminal=yes"));
    try std.testing.expectError(error.InvalidQueryParam, parseAdminGetQuery("unknown=1"));

    var out: std.Io.Writer.Allocating = .init(a);
    defer out.deinit();
    try json_out.writeLayoutResult(&out.writer, .{
        .id = @splat(0xaa),
        .decision = .accepted,
        .phase = .completed,
        .started = 10,
        .activated = 15,
        .completed = 20,
    });
    var parsed = try std.json.parseFromSlice(std.json.Value, a, out.written(), .{});
    defer parsed.deinit();
    try std.testing.expectEqualStrings("accepted", parsed.value.object.get("decision").?.string);
    try std.testing.expectEqualStrings("completed", parsed.value.object.get("phase").?.string);
    try std.testing.expectEqual(true, parsed.value.object.get("terminal").?.bool);
}
