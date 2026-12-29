//! Authenticated cluster-consistent HLC online backup, verification, and restore DTOs (`ZS-295`).
//! Pure client wire schema (`std` + sibling `bytes`/`types` only).
const std = @import("std");
const bytes = @import("bytes.zig");
const Method = @import("types.zig").Method;

pub const Decision = enum(u8) {
    accepted = 0,
    collision = 1,
    occupied = 2,
    invalid_repo = 3,
    not_found = 4,
    corrupt = 5,
    incompatible_schema = 6,
};

pub const BackupPhase = enum(u8) {
    preparing = 0,
    capturing = 1,
    uploading = 2,
    completed = 3,
    failed = 4,
};

pub const RestorePhase = enum(u8) {
    preparing = 0,
    verifying = 1,
    installing = 2,
    rebuilding = 3,
    completed = 4,
    failed = 5,
};

pub fn validatePathWire(p: []const u8) !void {
    if (p.len == 0 or p.len > 4096 or !std.unicode.utf8ValidateSlice(p)) return error.InvalidBackupRequest;
    for (p) |ch| if (ch < 0x20 or ch == 0x7f) return error.InvalidBackupRequest;
    var it = std.mem.splitAny(u8, p, "/\\");
    while (it.next()) |seg| {
        if (std.mem.eql(u8, seg, "..")) return error.InvalidBackupRequest;
    }
}

pub const BackupInput = struct {
    domain: [16]u8,
    id: [16]u8,
    repo_path: []const u8 = "",
    parent_backup_id: ?[16]u8 = null,
    wait_terminal: bool = false,

    pub fn validate(self: BackupInput, method: Method) !void {
        if (method == .begin_backup) {
            try validatePathWire(self.repo_path);
        } else if (method == .get_backup) {
            if (self.repo_path.len != 0 or self.parent_backup_id != null) return error.InvalidBackupRequest;
        } else return error.UnsupportedMethod;
    }

    pub fn write(self: BackupInput, w: *bytes.Writer, method: Method) !void {
        try self.validate(method);
        try w.put(&self.domain);
        try w.put(&self.id);
        if (method == .begin_backup) {
            try w.blob(self.repo_path);
            try w.int(u8, @intFromBool(self.parent_backup_id != null));
            if (self.parent_backup_id) |pid| try w.put(&pid);
            try w.int(u8, @intFromBool(self.wait_terminal));
        } else {
            try w.int(u8, @intFromBool(self.wait_terminal));
        }
    }

    pub fn read(a: std.mem.Allocator, input: []const u8, method: Method, domain: [16]u8) !BackupInput {
        var r = bytes.Reader{ .bytes = input };
        var v = BackupInput{
            .domain = (try r.take(16))[0..16].*,
            .id = (try r.take(16))[0..16].*,
        };
        errdefer v.deinit(a);
        if (!std.mem.eql(u8, &v.domain, &domain)) return error.WrongDomain;
        if (method == .begin_backup) {
            const raw_rp = try r.blob();
            v.repo_path = if (raw_rp.len != 0) try a.dupe(u8, raw_rp) else "";
            v.parent_backup_id = switch (try r.int(u8)) {
                0 => null,
                1 => (try r.take(16))[0..16].*,
                else => return error.InvalidBackupRequest,
            };
            v.wait_terminal = switch (try r.int(u8)) {
                0 => false,
                1 => true,
                else => return error.InvalidBackupRequest,
            };
        } else if (method == .get_backup) {
            v.wait_terminal = switch (try r.int(u8)) {
                0 => false,
                1 => true,
                else => return error.InvalidBackupRequest,
            };
        } else return error.UnsupportedMethod;
        try r.end();
        try v.validate(method);
        return v;
    }

    pub fn deinit(self: *BackupInput, a: std.mem.Allocator) void {
        if (self.repo_path.len != 0) a.free(self.repo_path);
        self.* = undefined;
    }
};

pub const BackupResult = struct {
    id: [16]u8,
    decision: Decision,
    phase: BackupPhase,
    backup_ts: u64 = 0,
    shards: u32 = 0,
    total_blobs: u64 = 0,
    new_blobs: u64 = 0,
    reused_blobs: u64 = 0,
    total_bytes: u64 = 0,
    new_bytes: u64 = 0,
    started: u64 = 0,
    completed: u64 = 0,
    message: []const u8 = "",

    pub fn isTerminal(self: BackupResult) bool {
        return self.decision != .accepted or self.phase == .completed or self.phase == .failed;
    }

    pub fn write(self: BackupResult, w: *bytes.Writer) !void {
        try w.put(&self.id);
        try w.int(u8, @intFromEnum(self.decision));
        try w.int(u8, @intFromEnum(self.phase));
        try w.int(u64, self.backup_ts);
        try w.int(u32, self.shards);
        try w.int(u64, self.total_blobs);
        try w.int(u64, self.new_blobs);
        try w.int(u64, self.reused_blobs);
        try w.int(u64, self.total_bytes);
        try w.int(u64, self.new_bytes);
        try w.int(u64, self.started);
        try w.int(u64, self.completed);
        try w.blob(self.message);
    }

    pub fn read(a: std.mem.Allocator, input: []const u8) !BackupResult {
        var r = bytes.Reader{ .bytes = input };
        const id = (try r.take(16))[0..16].*;
        const decision = std.enums.fromInt(Decision, try r.int(u8)) orelse return error.InvalidBackupResult;
        const phase = std.enums.fromInt(BackupPhase, try r.int(u8)) orelse return error.InvalidBackupResult;
        const backup_ts = try r.int(u64);
        const shards = try r.int(u32);
        const total_blobs = try r.int(u64);
        const new_blobs = try r.int(u64);
        const reused_blobs = try r.int(u64);
        const total_bytes = try r.int(u64);
        const new_bytes = try r.int(u64);
        const started = try r.int(u64);
        const completed = try r.int(u64);
        const msg_raw = try r.blob();
        try r.end();
        const msg = if (msg_raw.len != 0) try a.dupe(u8, msg_raw) else "";
        return .{
            .id = id,
            .decision = decision,
            .phase = phase,
            .backup_ts = backup_ts,
            .shards = shards,
            .total_blobs = total_blobs,
            .new_blobs = new_blobs,
            .reused_blobs = reused_blobs,
            .total_bytes = total_bytes,
            .new_bytes = new_bytes,
            .started = started,
            .completed = completed,
            .message = msg,
        };
    }
};

pub const VerifyInput = struct {
    domain: [16]u8,
    repo_path: []const u8,
    backup_id: ?[16]u8 = null,

    pub fn validate(self: VerifyInput) !void {
        try validatePathWire(self.repo_path);
    }

    pub fn write(self: VerifyInput, w: *bytes.Writer) !void {
        try self.validate();
        try w.put(&self.domain);
        try w.blob(self.repo_path);
        try w.int(u8, @intFromBool(self.backup_id != null));
        if (self.backup_id) |bid| try w.put(&bid);
    }

    pub fn read(a: std.mem.Allocator, input: []const u8, domain: [16]u8) !VerifyInput {
        var r = bytes.Reader{ .bytes = input };
        const dom = (try r.take(16))[0..16].*;
        if (!std.mem.eql(u8, &dom, &domain)) return error.WrongDomain;
        const rp = try a.dupe(u8, try r.blob());
        errdefer a.free(rp);
        const bid: ?[16]u8 = switch (try r.int(u8)) {
            0 => null,
            1 => (try r.take(16))[0..16].*,
            else => return error.InvalidBackupRequest,
        };
        try r.end();
        const out = VerifyInput{ .domain = dom, .repo_path = rp, .backup_id = bid };
        try out.validate();
        return out;
    }

    pub fn deinit(self: *VerifyInput, a: std.mem.Allocator) void {
        a.free(self.repo_path);
        self.* = undefined;
    }
};

pub const VerifyResult = struct {
    valid: bool,
    backup_id: [16]u8 = @splat(0),
    backup_ts: u64 = 0,
    shards: u32 = 0,
    verified_blobs: u64 = 0,
    verified_bytes: u64 = 0,
    message: []const u8 = "",

    pub fn write(self: VerifyResult, w: *bytes.Writer) !void {
        try w.int(u8, @intFromBool(self.valid));
        try w.put(&self.backup_id);
        try w.int(u64, self.backup_ts);
        try w.int(u32, self.shards);
        try w.int(u64, self.verified_blobs);
        try w.int(u64, self.verified_bytes);
        try w.blob(self.message);
    }

    pub fn read(a: std.mem.Allocator, input: []const u8) !VerifyResult {
        var r = bytes.Reader{ .bytes = input };
        const valid = switch (try r.int(u8)) {
            0 => false,
            1 => true,
            else => return error.InvalidBackupResult,
        };
        const bid = (try r.take(16))[0..16].*;
        const bts = try r.int(u64);
        const shards = try r.int(u32);
        const vblobs = try r.int(u64);
        const vbytes = try r.int(u64);
        const msg_raw = try r.blob();
        try r.end();
        const msg = if (msg_raw.len != 0) try a.dupe(u8, msg_raw) else "";
        return .{
            .valid = valid,
            .backup_id = bid,
            .backup_ts = bts,
            .shards = shards,
            .verified_blobs = vblobs,
            .verified_bytes = vbytes,
            .message = msg,
        };
    }
};

pub const RestoreInput = struct {
    domain: [16]u8,
    id: [16]u8,
    repo_path: []const u8 = "",
    backup_id: ?[16]u8 = null,
    kinds: []const []const u8 = &.{},
    wait_terminal: bool = false,

    pub fn validate(self: RestoreInput, method: Method) !void {
        if (method == .begin_restore) {
            try validatePathWire(self.repo_path);
            if (self.kinds.len > 1024) return error.InvalidRestoreRequest;
            for (self.kinds, 0..) |k, i| {
                if (k.len == 0 or k.len > 256 or !std.unicode.utf8ValidateSlice(k)) return error.InvalidRestoreRequest;
                for (self.kinds[0..i]) |prev| {
                    if (std.mem.eql(u8, prev, k)) return error.InvalidRestoreRequest;
                }
            }
        } else if (method == .get_restore) {
            if (self.repo_path.len != 0 or self.backup_id != null or self.kinds.len != 0) {
                return error.InvalidRestoreRequest;
            }
        } else return error.UnsupportedMethod;
    }

    pub fn write(self: RestoreInput, w: *bytes.Writer, method: Method) !void {
        try self.validate(method);
        try w.put(&self.domain);
        try w.put(&self.id);
        if (method == .begin_restore) {
            try w.blob(self.repo_path);
            try w.int(u8, @intFromBool(self.backup_id != null));
            if (self.backup_id) |bid| try w.put(&bid);
            try w.int(u32, @intCast(self.kinds.len));
            for (self.kinds) |k| try w.blob(k);
            try w.int(u8, @intFromBool(self.wait_terminal));
        } else {
            try w.int(u8, @intFromBool(self.wait_terminal));
        }
    }

    pub fn read(a: std.mem.Allocator, input: []const u8, method: Method, domain: [16]u8) !RestoreInput {
        var r = bytes.Reader{ .bytes = input };
        var v = RestoreInput{
            .domain = (try r.take(16))[0..16].*,
            .id = (try r.take(16))[0..16].*,
        };
        errdefer v.deinit(a);
        if (!std.mem.eql(u8, &v.domain, &domain)) return error.WrongDomain;
        if (method == .begin_restore) {
            const raw_rp = try r.blob();
            v.repo_path = if (raw_rp.len != 0) try a.dupe(u8, raw_rp) else "";
            v.backup_id = switch (try r.int(u8)) {
                0 => null,
                1 => (try r.take(16))[0..16].*,
                else => return error.InvalidRestoreRequest,
            };
            const nk = try r.int(u32);
            if (nk > 1024 or nk > (input.len - r.offset) / 4) return error.InvalidRestoreRequest;
            if (nk != 0) {
                const ks = try a.alloc([]const u8, nk);
                var built: usize = 0;
                errdefer {
                    for (ks[0..built]) |s| if (s.len != 0) a.free(s);
                    a.free(ks);
                }
                for (ks) |*dst| {
                    const raw_k = try r.blob();
                    dst.* = if (raw_k.len != 0) try a.dupe(u8, raw_k) else "";
                    built += 1;
                }
                v.kinds = ks;
            }
            v.wait_terminal = switch (try r.int(u8)) {
                0 => false,
                1 => true,
                else => return error.InvalidRestoreRequest,
            };
        } else if (method == .get_restore) {
            v.wait_terminal = switch (try r.int(u8)) {
                0 => false,
                1 => true,
                else => return error.InvalidRestoreRequest,
            };
        } else return error.UnsupportedMethod;
        try r.end();
        try v.validate(method);
        return v;
    }

    pub fn deinit(self: *RestoreInput, a: std.mem.Allocator) void {
        if (self.repo_path.len != 0) a.free(self.repo_path);
        if (self.kinds.len != 0) {
            for (self.kinds) |k| if (k.len != 0) a.free(k);
            a.free(self.kinds);
        }
        self.* = undefined;
    }
};

pub const RestoreResult = struct {
    id: [16]u8,
    decision: Decision,
    phase: RestorePhase,
    backup_id: [16]u8 = @splat(0),
    backup_ts: u64 = 0,
    restored_shards: u32 = 0,
    restored_entities: u64 = 0,
    started: u64 = 0,
    completed: u64 = 0,
    message: []const u8 = "",

    pub fn isTerminal(self: RestoreResult) bool {
        return self.decision != .accepted or self.phase == .completed or self.phase == .failed;
    }

    pub fn write(self: RestoreResult, w: *bytes.Writer) !void {
        try w.put(&self.id);
        try w.int(u8, @intFromEnum(self.decision));
        try w.int(u8, @intFromEnum(self.phase));
        try w.put(&self.backup_id);
        try w.int(u64, self.backup_ts);
        try w.int(u32, self.restored_shards);
        try w.int(u64, self.restored_entities);
        try w.int(u64, self.started);
        try w.int(u64, self.completed);
        try w.blob(self.message);
    }

    pub fn read(a: std.mem.Allocator, input: []const u8) !RestoreResult {
        var r = bytes.Reader{ .bytes = input };
        const id = (try r.take(16))[0..16].*;
        const decision = std.enums.fromInt(Decision, try r.int(u8)) orelse return error.InvalidRestoreResult;
        const phase = std.enums.fromInt(RestorePhase, try r.int(u8)) orelse return error.InvalidRestoreResult;
        const bid = (try r.take(16))[0..16].*;
        const bts = try r.int(u64);
        const rshards = try r.int(u32);
        const rents = try r.int(u64);
        const started = try r.int(u64);
        const completed = try r.int(u64);
        const msg_raw = try r.blob();
        try r.end();
        const msg = if (msg_raw.len != 0) try a.dupe(u8, msg_raw) else "";
        return .{
            .id = id,
            .decision = decision,
            .phase = phase,
            .backup_id = bid,
            .backup_ts = bts,
            .restored_shards = rshards,
            .restored_entities = rents,
            .started = started,
            .completed = completed,
            .message = msg,
        };
    }
};

test "backup wire DTOs round-trip cleanly and reject path traversal" {
    const a = std.testing.allocator;
    const dom: [16]u8 = @splat(0x22);
    const id: [16]u8 = @splat(0x33);

    try std.testing.expectError(error.InvalidBackupRequest, (BackupInput{
        .domain = dom,
        .id = id,
        .repo_path = "/var/backups/../etc/passwd",
    }).validate(.begin_backup));

    const req = RestoreInput{
        .domain = dom,
        .id = id,
        .repo_path = "/var/backups/zs-prod",
        .backup_id = @splat(0x44),
        .kinds = &.{ "article", "author" },
        .wait_terminal = true,
    };
    var measured = bytes.Writer{};
    try req.write(&measured, .begin_restore);
    const buf = try a.alloc(u8, measured.offset);
    defer a.free(buf);
    var w = bytes.Writer{ .bytes = buf };
    try req.write(&w, .begin_restore);

    var dec = try RestoreInput.read(a, buf, .begin_restore, dom);
    defer dec.deinit(a);
    try std.testing.expectEqualStrings("/var/backups/zs-prod", dec.repo_path);
    try std.testing.expectEqual(@as(usize, 2), dec.kinds.len);
    try std.testing.expectEqualStrings("article", dec.kinds[0]);
    try std.testing.expectEqual(true, dec.wait_terminal);

    // Trailing bytes or post-parse validation failure MUST NOT leak allocated fields.
    var trailing = try a.alloc(u8, buf.len + 1);
    defer a.free(trailing);
    @memcpy(trailing[0..buf.len], buf);
    trailing[buf.len] = 0xAA;
    try std.testing.expectError(error.TrailingInput, RestoreInput.read(a, trailing, .begin_restore, dom));

    // BackupInput with invalid path or trailing byte MUST NOT leak `repo_path`.
    var bad_backup: [128]u8 = undefined;
    var bw = bytes.Writer{ .bytes = &bad_backup };
    try bw.put(&dom);
    try bw.put(&id);
    try bw.blob("/tmp/../evil");
    try bw.int(u8, 0);
    try bw.int(u8, 0);
    try std.testing.expectError(error.InvalidBackupRequest, BackupInput.read(a, bad_backup[0..bw.offset], .begin_backup, dom));

    var good_backup: [128]u8 = undefined;
    var gw = bytes.Writer{ .bytes = &good_backup };
    try (BackupInput{ .domain = dom, .id = id, .repo_path = "/var/backups/ok" }).write(&gw, .begin_backup);
    good_backup[gw.offset] = 0xFF;
    try std.testing.expectError(error.TrailingInput, BackupInput.read(a, good_backup[0 .. gw.offset + 1], .begin_backup, dom));

    // RestoreInput with duplicate kinds fails validate() without leaking `repo_path` or `kinds`.
    var dup_restore: [256]u8 = undefined;
    var drw = bytes.Writer{ .bytes = &dup_restore };
    try drw.put(&dom);
    try drw.put(&id);
    try drw.blob("/var/backups/ok");
    try drw.int(u8, 0);
    try drw.int(u32, 2);
    try drw.blob("article");
    try drw.blob("article");
    try drw.int(u8, 0);
    try std.testing.expectError(error.InvalidRestoreRequest, RestoreInput.read(a, dup_restore[0..drw.offset], .begin_restore, dom));
}
