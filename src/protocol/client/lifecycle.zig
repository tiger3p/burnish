//! Data lifecycle (`delete_by_query`, `update_by_query`) and online encryption
//! key rotation DTOs & canonical wire codecs (`ZS-297`).
//! Pure client wire schema (`std` + sibling `protocol` modules only).
const std = @import("std");
const bytes = @import("bytes.zig");
const types = @import("types.zig");
const query_codec = @import("../search/query.zig");
const Sha256 = @import("../sha256.zig").Sha256;

pub const Method = types.Method;

pub const ByQueryOp = enum(u8) {
    delete_by_query = 0,
    update_by_query = 1,
};

pub const ConflictsPolicy = enum(u8) {
    proceed = 0,
    abort = 1,
};

pub const ByQueryDecision = enum(u8) {
    accepted = 0,
    busy = 1,
    collision = 2,
    invalid = 3,
    not_found = 4,
};

pub const ByQueryPhase = enum(u8) {
    scanning = 0,
    mutating = 1,
    completed = 2,
    cancelled = 3,
    failed = 4,
    aborted_conflict = 5,
};

pub const default_batch_size: u32 = 256;
pub const max_batch_size: u32 = 4096;

pub const ByQueryInput = struct {
    domain: [16]u8,
    id: [16]u8,
    kinds: ?[]const []const u8 = null,
    query: types.Query = .match_all,
    relations: types.search_relations.Plan = .{},
    mode: types.Mode = .fresh,
    conflicts: ConflictsPolicy = .proceed,
    batch_size: u32 = default_batch_size,
    max_docs: u64 = 0,
    requests_per_second: u64 = 0,
    /// Canonical encoded `values.Value` patch object (`fields`, `clear`, `reference_edits`,
    /// `ttl_ms` / `expires_at_ms`) for `begin_update_by_query`; empty otherwise.
    patch_body: []const u8 = &.{},
    wait_terminal: bool = false,

    pub fn validate(self: ByQueryInput, method: Method) !void {
        switch (method) {
            .begin_delete_by_query, .begin_update_by_query => {
                if (self.batch_size == 0 or self.batch_size > max_batch_size) return error.InvalidByQueryRequest;
                if (self.kinds) |ks| {
                    if (ks.len == 0) return error.InvalidByQueryRequest;
                    for (ks) |k| {
                        if (k.len == 0 or !std.unicode.utf8ValidateSlice(k)) return error.InvalidByQueryRequest;
                    }
                }
                try query_codec.validateQuery(self.query);
                try query_codec.rejectExternalNodes(self.query, true);
                if (!self.relations.empty()) try self.relations.validateStages();
                try self.relations.validateQueryRelationRefs(null, self.query);
                if (method == .begin_delete_by_query and self.patch_body.len != 0) return error.InvalidByQueryRequest;
                if (method == .begin_update_by_query and self.patch_body.len == 0) return error.InvalidByQueryRequest;
            },
            .get_by_query => {
                if (self.kinds != null or self.patch_body.len != 0) return error.InvalidByQueryRequest;
            },
            .cancel_by_query => {
                if (self.kinds != null or self.patch_body.len != 0 or self.wait_terminal) return error.InvalidByQueryRequest;
            },
            else => return error.UnsupportedMethod,
        }
    }

    fn writeCoreIdentityFields(self: ByQueryInput, w: *bytes.Writer, method: Method) !void {
        try w.put(&self.domain);
        try w.put(&self.id);
        try w.int(u8, if (method == .begin_update_by_query) @as(u8, 1) else 0);
        try w.int(u8, @intFromBool(self.kinds != null));
        if (self.kinds) |ks| {
            try w.int(u32, std.math.cast(u32, ks.len) orelse return error.InputTooLarge);
            for (ks) |k| try w.blob(k);
        }
        try query_codec.write(w, self.query);
        try types.search_values.write(w, self.relations);
        switch (self.mode) {
            .nrt => try w.int(u8, 1),
            .fresh => try w.int(u8, 2),
            .at_least => |v| {
                try w.int(u8, 3);
                try w.put(&v.encode());
            },
        }
        try w.int(u8, @intFromEnum(self.conflicts));
        try w.int(u32, self.batch_size);
        try w.int(u64, self.max_docs);
        try w.int(u64, self.requests_per_second);
        try w.blob(self.patch_body);
    }

    /// Canonical SHA-256 digest of the task definition (independent of `wait_terminal`)
    /// for idempotent task deduplication and collision detection in `MetaState`.
    pub fn computeDigest(self: ByQueryInput, a: std.mem.Allocator, method: Method) ![32]u8 {
        try self.validate(method);
        var measured = bytes.Writer{};
        try self.writeCoreIdentityFields(&measured, method);
        const buf = try a.alloc(u8, measured.offset);
        defer a.free(buf);
        var w = bytes.Writer{ .bytes = buf };
        try self.writeCoreIdentityFields(&w, method);
        var h = Sha256.init(.{});
        h.update("burnish-by-query-v1");
        h.update(buf);
        return h.finalResult();
    }

    pub fn write(self: ByQueryInput, w: *bytes.Writer, method: Method) !void {
        try self.validate(method);
        try w.put(&self.domain);
        try w.put(&self.id);
        switch (method) {
            .begin_delete_by_query, .begin_update_by_query => {
                try w.int(u8, @intFromBool(self.kinds != null));
                if (self.kinds) |ks| {
                    try w.int(u32, std.math.cast(u32, ks.len) orelse return error.InputTooLarge);
                    for (ks) |k| try w.blob(k);
                }
                try query_codec.write(w, self.query);
                try types.search_values.write(w, self.relations);
                switch (self.mode) {
                    .nrt => try w.int(u8, 1),
                    .fresh => try w.int(u8, 2),
                    .at_least => |v| {
                        try w.int(u8, 3);
                        try w.put(&v.encode());
                    },
                }
                try w.int(u8, @intFromEnum(self.conflicts));
                try w.int(u32, self.batch_size);
                try w.int(u64, self.max_docs);
                try w.int(u64, self.requests_per_second);
                if (method == .begin_update_by_query) {
                    try w.blob(self.patch_body);
                }
                try w.int(u8, @intFromBool(self.wait_terminal));
            },
            .get_by_query => {
                try w.int(u8, @intFromBool(self.wait_terminal));
            },
            .cancel_by_query => {},
            else => return error.UnsupportedMethod,
        }
    }

    pub fn read(a: std.mem.Allocator, input: []const u8, method: Method, expected_domain: [16]u8) !ByQueryInput {
        var r = bytes.Reader{ .bytes = input };
        const dom = (try r.take(16))[0..16].*;
        if (!std.mem.eql(u8, &dom, &expected_domain)) return error.WrongDomain;
        const id = (try r.take(16))[0..16].*;

        switch (method) {
            .begin_delete_by_query, .begin_update_by_query => {
                const kinds: ?[]const []const u8 = switch (try r.int(u8)) {
                    0 => null,
                    1 => blk: {
                        const n = try r.int(u32);
                        if (n == 0 or n > (input.len - r.offset) / 4) return error.InvalidByQueryRequest;
                        const out = try a.alloc([]const u8, n);
                        for (out) |*dst| dst.* = try a.dupe(u8, try r.blob());
                        break :blk out;
                    },
                    else => return error.InvalidByQueryRequest,
                };
                const query = try query_codec.read(a, &r);
                const relations = try types.search_values.read(types.search_relations.Plan, a, &r);
                try relations.validate(a);
                try relations.validateQueryRelationRefs(a, query);
                const mode: types.Mode = switch (try r.int(u8)) {
                    1 => .nrt,
                    2 => .fresh,
                    3 => .{ .at_least = try types.WriteVersion.decode(try r.take(24), expected_domain) },
                    else => return error.InvalidByQueryRequest,
                };
                const conflicts = std.enums.fromInt(ConflictsPolicy, try r.int(u8)) orelse return error.InvalidByQueryRequest;
                const batch_size = try r.int(u32);
                const max_docs = try r.int(u64);
                const rps = try r.int(u64);
                const patch_body = if (method == .begin_update_by_query) try a.dupe(u8, try r.blob()) else &.{};
                const wait_terminal = switch (try r.int(u8)) {
                    0 => false,
                    1 => true,
                    else => return error.InvalidByQueryRequest,
                };
                try r.end();
                const out = ByQueryInput{
                    .domain = dom,
                    .id = id,
                    .kinds = kinds,
                    .query = query,
                    .relations = relations,
                    .mode = mode,
                    .conflicts = conflicts,
                    .batch_size = batch_size,
                    .max_docs = max_docs,
                    .requests_per_second = rps,
                    .patch_body = patch_body,
                    .wait_terminal = wait_terminal,
                };
                try out.validate(method);
                return out;
            },
            .get_by_query => {
                const wait_terminal = switch (try r.int(u8)) {
                    0 => false,
                    1 => true,
                    else => return error.InvalidByQueryRequest,
                };
                try r.end();
                return .{ .domain = dom, .id = id, .wait_terminal = wait_terminal };
            },
            .cancel_by_query => {
                try r.end();
                return .{ .domain = dom, .id = id };
            },
            else => return error.UnsupportedMethod,
        }
    }
};

pub const ByQueryResult = struct {
    id: [16]u8,
    op: ByQueryOp = .delete_by_query,
    decision: ByQueryDecision,
    phase: ByQueryPhase,
    conflicts_policy: ConflictsPolicy = .proceed,
    cancel_requested: bool = false,
    snapshot_hlc: u64 = 0,
    version: ?types.WriteVersion = null,
    matched: u64 = 0,
    succeeded: u64 = 0,
    version_conflicts: u64 = 0,
    batches: u64 = 0,
    started: u64 = 0,
    completed: u64 = 0,
    message: []const u8 = "",

    pub fn isTerminal(self: ByQueryResult) bool {
        return self.decision != .accepted or switch (self.phase) {
            .completed, .cancelled, .failed, .aborted_conflict => true,
            .scanning, .mutating => false,
        };
    }

    pub fn write(self: ByQueryResult, w: *bytes.Writer) !void {
        try w.put(&self.id);
        try w.int(u8, @intFromEnum(self.op));
        try w.int(u8, @intFromEnum(self.decision));
        try w.int(u8, @intFromEnum(self.phase));
        try w.int(u8, @intFromEnum(self.conflicts_policy));
        try w.int(u8, @intFromBool(self.cancel_requested));
        try w.int(u64, self.snapshot_hlc);
        try w.int(u8, @intFromBool(self.version != null));
        if (self.version) |v| try w.put(&v.encode());
        try w.int(u64, self.matched);
        try w.int(u64, self.succeeded);
        try w.int(u64, self.version_conflicts);
        try w.int(u64, self.batches);
        try w.int(u64, self.started);
        try w.int(u64, self.completed);
        try w.blob(self.message);
    }

    pub fn read(a: std.mem.Allocator, input: []const u8, expected_domain: [16]u8) !ByQueryResult {
        var r = bytes.Reader{ .bytes = input };
        const id = (try r.take(16))[0..16].*;
        const op = std.enums.fromInt(ByQueryOp, try r.int(u8)) orelse return error.InvalidByQueryResult;
        const decision = std.enums.fromInt(ByQueryDecision, try r.int(u8)) orelse return error.InvalidByQueryResult;
        const phase = std.enums.fromInt(ByQueryPhase, try r.int(u8)) orelse return error.InvalidByQueryResult;
        const conflicts_policy = std.enums.fromInt(ConflictsPolicy, try r.int(u8)) orelse return error.InvalidByQueryResult;
        const cancel_requested = switch (try r.int(u8)) {
            0 => false,
            1 => true,
            else => return error.InvalidByQueryResult,
        };
        const snapshot_hlc = try r.int(u64);
        const version: ?types.WriteVersion = switch (try r.int(u8)) {
            0 => null,
            1 => try types.WriteVersion.decode(try r.take(24), expected_domain),
            else => return error.InvalidByQueryResult,
        };
        const matched = try r.int(u64);
        const succeeded = try r.int(u64);
        const version_conflicts = try r.int(u64);
        const batches = try r.int(u64);
        const started = try r.int(u64);
        const completed = try r.int(u64);
        const msg_raw = try r.blob();
        try r.end();
        const msg = if (msg_raw.len != 0) try a.dupe(u8, msg_raw) else "";
        return .{
            .id = id,
            .op = op,
            .decision = decision,
            .phase = phase,
            .conflicts_policy = conflicts_policy,
            .cancel_requested = cancel_requested,
            .snapshot_hlc = snapshot_hlc,
            .version = version,
            .matched = matched,
            .succeeded = succeeded,
            .version_conflicts = version_conflicts,
            .batches = batches,
            .started = started,
            .completed = completed,
            .message = msg,
        };
    }
};

pub const RotateKeyInput = struct {
    domain: [16]u8,
    /// Optional cipher algorithm name (`"xchacha20-poly1305"` or `"aes-256-gcm"`);
    /// when `null`, rotates using the active primary key's current algorithm.
    algorithm: ?[]const u8 = null,

    pub fn validate(self: RotateKeyInput) !void {
        if (self.algorithm) |alg| {
            if (alg.len == 0 or alg.len > 64 or !std.unicode.utf8ValidateSlice(alg)) {
                return error.InvalidLifecycleRequest;
            }
        }
    }

    pub fn write(self: RotateKeyInput, w: *bytes.Writer) !void {
        try self.validate();
        try w.put(&self.domain);
        try w.int(u8, @intFromBool(self.algorithm != null));
        if (self.algorithm) |alg| try w.blob(alg);
    }

    pub fn read(a: std.mem.Allocator, input: []const u8, expected_domain: [16]u8) !RotateKeyInput {
        var r = bytes.Reader{ .bytes = input };
        const dom = (try r.take(16))[0..16].*;
        if (!std.mem.eql(u8, &dom, &expected_domain)) return error.WrongDomain;
        const alg: ?[]const u8 = switch (try r.int(u8)) {
            0 => null,
            1 => try a.dupe(u8, try r.blob()),
            else => return error.InvalidLifecycleRequest,
        };
        errdefer if (alg) |s| a.free(s);
        try r.end();
        const out = RotateKeyInput{ .domain = dom, .algorithm = alg };
        try out.validate();
        return out;
    }
};

pub const RotateKeyResult = struct {
    active_key_id: u32,
    keyring_revision: u64,
    historical_keys: u32,
    algorithm: []const u8,

    pub fn write(self: RotateKeyResult, w: *bytes.Writer) !void {
        if (self.active_key_id == 0 or self.algorithm.len == 0) return error.InvalidLifecycleResult;
        try w.int(u32, self.active_key_id);
        try w.int(u64, self.keyring_revision);
        try w.int(u32, self.historical_keys);
        try w.blob(self.algorithm);
    }

    pub fn read(a: std.mem.Allocator, input: []const u8) !RotateKeyResult {
        var r = bytes.Reader{ .bytes = input };
        const active_key_id = try r.int(u32);
        const keyring_revision = try r.int(u64);
        const historical_keys = try r.int(u32);
        const alg_raw = try r.blob();
        try r.end();
        if (active_key_id == 0 or alg_raw.len == 0 or alg_raw.len > 64 or !std.unicode.utf8ValidateSlice(alg_raw)) {
            return error.InvalidLifecycleResult;
        }
        return .{
            .active_key_id = active_key_id,
            .keyring_revision = keyring_revision,
            .historical_keys = historical_keys,
            .algorithm = try a.dupe(u8, alg_raw),
        };
    }
};

test "lifecycle wire codecs roundtrip ByQueryInput/ByQueryResult and RotateKeyInput/RotateKeyResult" {
    const a = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();

    const dom: [16]u8 = @splat(0x42);
    const tid: [16]u8 = @splat(0x99);
    const ks = [_][]const u8{"article"};

    const req = ByQueryInput{
        .domain = dom,
        .id = tid,
        .kinds = &ks,
        .query = .match_all,
        .mode = .fresh,
        .conflicts = .abort,
        .batch_size = 128,
        .max_docs = 5000,
        .requests_per_second = 1000,
        .patch_body = "patch_bytes",
        .wait_terminal = true,
    };

    var m = bytes.Writer{};
    try req.write(&m, .begin_update_by_query);
    const buf = try a.alloc(u8, m.offset);
    defer a.free(buf);
    var w = bytes.Writer{ .bytes = buf };
    try req.write(&w, .begin_update_by_query);

    const decoded = try ByQueryInput.read(aa, buf, .begin_update_by_query, dom);
    try std.testing.expectEqualSlices(u8, &tid, &decoded.id);
    try std.testing.expectEqualStrings("article", decoded.kinds.?[0]);
    try std.testing.expectEqual(ConflictsPolicy.abort, decoded.conflicts);
    try std.testing.expectEqual(@as(u32, 128), decoded.batch_size);
    try std.testing.expectEqual(@as(u64, 5000), decoded.max_docs);
    try std.testing.expectEqualStrings("patch_bytes", decoded.patch_body);
    try std.testing.expect(decoded.wait_terminal);

    // Digest must ignore `wait_terminal`.
    var req_async = req;
    req_async.wait_terminal = false;
    const d1 = try req.computeDigest(a, .begin_update_by_query);
    const d2 = try req_async.computeDigest(a, .begin_update_by_query);
    try std.testing.expectEqualSlices(u8, &d1, &d2);

    const res = ByQueryResult{
        .id = tid,
        .op = .update_by_query,
        .decision = .accepted,
        .phase = .completed,
        .conflicts_policy = .abort,
        .snapshot_hlc = 12345,
        .version = .{ .domain = dom, .sequence = 12399 },
        .matched = 10,
        .succeeded = 10,
        .batches = 1,
        .started = 100,
        .completed = 200,
    };
    var rm = bytes.Writer{};
    try res.write(&rm);
    const rbuf = try a.alloc(u8, rm.offset);
    defer a.free(rbuf);
    var rw = bytes.Writer{ .bytes = rbuf };
    try res.write(&rw);
    const rdec = try ByQueryResult.read(aa, rbuf, dom);
    try std.testing.expectEqual(@as(u64, 10), rdec.succeeded);
    try std.testing.expectEqual(@as(u64, 12399), rdec.version.?.sequence);

    const rot_in = RotateKeyInput{ .domain = dom, .algorithm = "aes-256-gcm" };
    var km = bytes.Writer{};
    try rot_in.write(&km);
    const kbuf = try a.alloc(u8, km.offset);
    defer a.free(kbuf);
    var kw = bytes.Writer{ .bytes = kbuf };
    try rot_in.write(&kw);
    const kdec = try RotateKeyInput.read(aa, kbuf, dom);
    try std.testing.expectEqualStrings("aes-256-gcm", kdec.algorithm.?);

    const rot_out = RotateKeyResult{
        .active_key_id = 2,
        .keyring_revision = 2,
        .historical_keys = 1,
        .algorithm = "aes-256-gcm",
    };
    var kom = bytes.Writer{};
    try rot_out.write(&kom);
    const kobuf = try a.alloc(u8, kom.offset);
    defer a.free(kobuf);
    var kow = bytes.Writer{ .bytes = kobuf };
    try rot_out.write(&kow);
    const kodec = try RotateKeyResult.read(aa, kobuf);
    try std.testing.expectEqual(@as(u32, 2), kodec.active_key_id);
    try std.testing.expectEqual(@as(u32, 1), kodec.historical_keys);
    try std.testing.expectEqualStrings("aes-256-gcm", kodec.algorithm);

    // ByQueryInput rejects internal `.membership_slot` nodes and relation-stage `.relation_ref` on both write and read.
    const bad_nodes = [_]types.QueryNode{.{ .membership_slot = 0 }};
    const bad_bq = ByQueryInput{
        .domain = dom,
        .id = tid,
        .kinds = &.{"article"},
        .query = .{ .plan = .{ .nodes = &bad_nodes, .root = 0 } },
    };
    var bad_w = bytes.Writer{};
    try std.testing.expectError(error.InvalidQueryGraph, bad_bq.write(&bad_w, .begin_delete_by_query));

    // Craft wire payload containing `.membership_slot` directly and verify `ByQueryInput.read` rejects it.
    var raw_bad: [256]u8 = undefined;
    var rbw = bytes.Writer{ .bytes = &raw_bad };
    try rbw.put(&dom);
    try rbw.put(&tid);
    try rbw.int(u8, 0); // kinds = null
    try query_codec.write(&rbw, bad_bq.query);
    try types.search_values.write(&rbw, types.search_relations.Plan{});
    try rbw.int(u8, 2); // mode = fresh
    try rbw.int(u8, 0); // conflicts = proceed
    try rbw.int(u32, 64); // batch_size
    try rbw.int(u64, 0); // max_docs
    try rbw.int(u64, 0); // rps
    try rbw.int(u8, 0); // wait_terminal
    try std.testing.expectError(error.InvalidQueryGraph, ByQueryInput.read(aa, raw_bad[0..rbw.offset], .begin_delete_by_query, dom));
}
