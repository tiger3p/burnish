//! Content-Addressed Cluster Backup Repository & `BRBCK001` Manifest Codec (`ZS-295`).
//!
//! Single Responsibility (`AGENTS.md §3`):
//! - Owns the on-disk / mounted / object-store-compatible backup repository layout:
//!     `<repo>/manifests/<32-hex-backup-id>.brbck`
//!     `<repo>/blobs/sha256/<2-hex>/<64-hex>.blob`
//!     `<repo>/latest`
//!     `<repo>/repo.key` (optional `BRKEY001` KEK-wrapped DEK for `ZS-297` encrypted backups)
//! - Deduplicates immutable 4 MiB `.brb` part chunks and `BRSHARD2` point-in-time
//!   state blobs by cryptographic digest (`SHA-256` in plaintext mode, keyed
//!   `HMAC-SHA256` + deterministic `BREAT001` AEAD in encrypted mode).
//! - Enforces atomic crash-safe writes (`0o600` `.tmp` -> `fsync` -> `rename` -> dir `fsync`)
//!   and fail-closed cryptographic verification on `verify` and `restore`.
const std = @import("std");
const builtin = @import("builtin");
const A = std.mem.Allocator;
const codec = @import("../codec.zig");
const hlc = @import("../journal/hlc.zig");
const durability = @import("../journal/durability.zig");
const at_rest_cipher = @import("../storage/at_rest_cipher.zig");
const Sha256 = std.crypto.hash.sha2.Sha256;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;

pub const manifest_magic = "BRBCK001";
pub const format_version: u32 = 1;
pub const canonical_chunk_bytes: usize = 4 * 1024 * 1024;
const outer_header_bytes: usize = 8 + 4 + 1 + 3 + 4; // 20B
const outer_trailer_bytes: usize = 32; // SHA-256
const max_manifest_bytes: usize = 64 * 1024 * 1024;
const hex_chars = "0123456789abcdef";

pub const SchemaEntry = struct {
    kind: []const u8,
    fingerprint: [32]u8,
    schema_bytes: []const u8,
    revision: u64,

    pub fn deinit(self: *SchemaEntry, a: A) void {
        a.free(self.kind);
        a.free(self.schema_bytes);
        self.* = undefined;
    }
};

pub const ChunkRef = struct {
    blob_id: [32]u8,
    raw_len: u32,
};

pub const PartEntry = struct {
    part_id: u32,
    total_bytes: u64,
    chunks: []ChunkRef,

    pub fn deinit(self: *PartEntry, a: A) void {
        a.free(self.chunks);
        self.* = undefined;
    }
};

pub const ShardEntry = struct {
    shard_id: u64,
    kind: []const u8,
    range_first: u64,
    range_last: u64,
    applied_index: u64,
    applied_term: u64,
    live_count: u64,
    tombstone_count: u64,
    state_blob_id: [32]u8,
    state_raw_len: u64,
    parts: []PartEntry,

    pub fn deinit(self: *ShardEntry, a: A) void {
        a.free(self.kind);
        for (self.parts) |*p| p.deinit(a);
        a.free(self.parts);
        self.* = undefined;
    }
};

pub const Manifest = struct {
    backup_id: [16]u8,
    parent_backup_id: ?[16]u8 = null,
    domain: [16]u8,
    backup_ts: hlc.Timestamp,
    created_unix_ns: u64,
    meta_epoch: u64,
    schemas: []SchemaEntry,
    shards: []ShardEntry,
    total_blobs: u64 = 0,
    new_blobs: u64 = 0,
    reused_blobs: u64 = 0,
    total_bytes: u64 = 0,
    new_bytes: u64 = 0,

    pub fn deinit(self: *Manifest, a: A) void {
        for (self.schemas) |*s| s.deinit(a);
        a.free(self.schemas);
        for (self.shards) |*sh| sh.deinit(a);
        a.free(self.shards);
        self.* = undefined;
    }

    pub fn encodeInner(self: Manifest, a: A) ![]u8 {
        var w = codec.Writer{ .allocator = a };
        errdefer w.deinit();
        try w.bytes.appendSlice(a, &self.backup_id);
        try w.int(u8, @intFromBool(self.parent_backup_id != null));
        if (self.parent_backup_id) |pid| try w.bytes.appendSlice(a, &pid);
        try w.bytes.appendSlice(a, &self.domain);
        try w.int(u64, self.backup_ts);
        try w.int(u64, self.created_unix_ns);
        try w.int(u64, self.meta_epoch);

        try w.int(u32, @intCast(self.schemas.len));
        for (self.schemas) |s| {
            try w.blob(s.kind);
            try w.bytes.appendSlice(a, &s.fingerprint);
            try w.blob(s.schema_bytes);
            try w.int(u64, s.revision);
        }

        try w.int(u32, @intCast(self.shards.len));
        for (self.shards) |sh| {
            try w.int(u64, sh.shard_id);
            try w.blob(sh.kind);
            try w.int(u64, sh.range_first);
            try w.int(u64, sh.range_last);
            try w.int(u64, sh.applied_index);
            try w.int(u64, sh.applied_term);
            try w.int(u64, sh.live_count);
            try w.int(u64, sh.tombstone_count);
            try w.bytes.appendSlice(a, &sh.state_blob_id);
            try w.int(u64, sh.state_raw_len);
            try w.int(u32, @intCast(sh.parts.len));
            for (sh.parts) |p| {
                try w.int(u32, p.part_id);
                try w.int(u64, p.total_bytes);
                try w.int(u32, @intCast(p.chunks.len));
                for (p.chunks) |c| {
                    try w.bytes.appendSlice(a, &c.blob_id);
                    try w.int(u32, c.raw_len);
                }
            }
        }

        try w.int(u64, self.total_blobs);
        try w.int(u64, self.new_blobs);
        try w.int(u64, self.reused_blobs);
        try w.int(u64, self.total_bytes);
        try w.int(u64, self.new_bytes);
        return w.bytes.toOwnedSlice(a);
    }

    pub fn decodeInner(a: A, bytes: []const u8) !Manifest {
        var r = codec.Reader{ .bytes = bytes };
        const backup_id = (try r.take(16))[0..16].*;
        const has_parent = try r.int(u8);
        const parent_id: ?[16]u8 = switch (has_parent) {
            0 => null,
            1 => (try r.take(16))[0..16].*,
            else => return error.CorruptBackupManifest,
        };
        const domain = (try r.take(16))[0..16].*;
        const backup_ts = try r.int(u64);
        const created_unix_ns = try r.int(u64);
        const meta_epoch = try r.int(u64);

        const n_schemas = try r.count(48);
        const schemas = try a.alloc(SchemaEntry, n_schemas);
        var built_schemas: usize = 0;
        errdefer {
            for (schemas[0..built_schemas]) |*s| s.deinit(a);
            a.free(schemas);
        }
        for (schemas) |*s| {
            const k = try a.dupe(u8, try r.blob());
            errdefer a.free(k);
            const fp = (try r.take(32))[0..32].*;
            const sb = try a.dupe(u8, try r.blob());
            errdefer a.free(sb);
            const rev = try r.int(u64);
            s.* = .{ .kind = k, .fingerprint = fp, .schema_bytes = sb, .revision = rev };
            built_schemas += 1;
        }

        const n_shards = try r.count(96);
        const shards = try a.alloc(ShardEntry, n_shards);
        var built_shards: usize = 0;
        errdefer {
            for (shards[0..built_shards]) |*sh| sh.deinit(a);
            a.free(shards);
        }
        for (shards) |*sh| {
            const sid = try r.int(u64);
            const k = try a.dupe(u8, try r.blob());
            errdefer a.free(k);
            const rf = try r.int(u64);
            const rl = try r.int(u64);
            const app_idx = try r.int(u64);
            const app_term = try r.int(u64);
            const live_c = try r.int(u64);
            const tomb_c = try r.int(u64);
            const state_bid = (try r.take(32))[0..32].*;
            const state_len = try r.int(u64);

            const n_parts = try r.count(16);
            const parts = try a.alloc(PartEntry, n_parts);
            var built_parts: usize = 0;
            errdefer {
                for (parts[0..built_parts]) |*p| p.deinit(a);
                a.free(parts);
            }
            for (parts) |*p| {
                const pid = try r.int(u32);
                const tbytes = try r.int(u64);
                const n_chunks = try r.count(36);
                const chunks = try a.alloc(ChunkRef, n_chunks);
                errdefer a.free(chunks);
                var sum_chunks: u64 = 0;
                for (chunks) |*c| {
                    c.* = .{
                        .blob_id = (try r.take(32))[0..32].*,
                        .raw_len = try r.int(u32),
                    };
                    if (c.raw_len == 0 or c.raw_len > canonical_chunk_bytes) return error.CorruptBackupManifest;
                    sum_chunks += c.raw_len;
                }
                if (sum_chunks != tbytes) return error.CorruptBackupManifest;
                p.* = .{ .part_id = pid, .total_bytes = tbytes, .chunks = chunks };
                built_parts += 1;
            }
            sh.* = .{
                .shard_id = sid,
                .kind = k,
                .range_first = rf,
                .range_last = rl,
                .applied_index = app_idx,
                .applied_term = app_term,
                .live_count = live_c,
                .tombstone_count = tomb_c,
                .state_blob_id = state_bid,
                .state_raw_len = state_len,
                .parts = parts,
            };
            built_shards += 1;
        }

        const total_blobs = try r.int(u64);
        const new_blobs = try r.int(u64);
        const reused_blobs = try r.int(u64);
        const total_bytes = try r.int(u64);
        const new_bytes = try r.int(u64);
        try r.end();

        return .{
            .backup_id = backup_id,
            .parent_backup_id = parent_id,
            .domain = domain,
            .backup_ts = backup_ts,
            .created_unix_ns = created_unix_ns,
            .meta_epoch = meta_epoch,
            .schemas = schemas,
            .shards = shards,
            .total_blobs = total_blobs,
            .new_blobs = new_blobs,
            .reused_blobs = reused_blobs,
            .total_bytes = total_bytes,
            .new_bytes = new_bytes,
        };
    }
};

pub fn encodeHex(comptime N: usize, bytes: [N]u8, out: *[N * 2]u8) []const u8 {
    for (bytes, 0..) |b, i| {
        out[i * 2] = hex_chars[b >> 4];
        out[i * 2 + 1] = hex_chars[b & 0x0f];
    }
    return out[0 .. N * 2];
}

pub fn decodeHex(comptime N: usize, hex_str: []const u8) ![N]u8 {
    if (hex_str.len != N * 2) return error.InvalidHex;
    var out: [N]u8 = undefined;
    for (0..N) |i| {
        const hi = std.fmt.charToDigit(hex_str[i * 2], 16) catch return error.InvalidHex;
        const lo = std.fmt.charToDigit(hex_str[i * 2 + 1], 16) catch return error.InvalidHex;
        out[i] = (hi << 4) | lo;
    }
    return out;
}

/// Validate a repository filesystem path: rejects empty strings, NUL/control bytes,
/// and `..` parent traversal segments.
pub fn validateRepoPath(path: []const u8) !void {
    if (path.len == 0 or path.len > 4096) return error.InvalidRepoPath;
    for (path) |ch| {
        if (ch < 0x20 or ch == 0x7f) return error.InvalidRepoPath;
    }
    var it = std.mem.splitAny(u8, path, "/\\");
    while (it.next()) |seg| {
        if (std.mem.eql(u8, seg, "..")) return error.InvalidRepoPath;
    }
}

pub fn computePlainBlobId(plain_chunk: []const u8) [32]u8 {
    var h = Sha256.init(.{});
    h.update("ZSBCK-BLOB-V1\x00");
    h.update(plain_chunk);
    var out: [32]u8 = undefined;
    h.final(&out);
    return out;
}

pub fn computeBlobId(repo_key: ?at_rest_cipher.ActiveKey, plain_chunk: []const u8) [32]u8 {
    if (repo_key) |rk| return rk.hmacBlobId(plain_chunk);
    return computePlainBlobId(plain_chunk);
}

fn expectedBlobDiskSize(encrypted: bool, raw_len: u64) ?u64 {
    if (!encrypted) return raw_len;
    return at_rest_cipher.zseatEncodedLen(raw_len) catch null;
}

pub fn createPrivateFile(io: std.Io, dir: std.Io.Dir, sub_path: []const u8) !std.Io.File {
    if (sub_path.len == 0 or sub_path.len >= std.fs.max_path_bytes) return error.InvalidRepoPath;
    if (builtin.os.tag != .windows) {
        var path_z_buf: [std.fs.max_path_bytes]u8 = undefined;
        @memcpy(path_z_buf[0..sub_path.len], sub_path);
        path_z_buf[sub_path.len] = 0;
        const path_z: [:0]const u8 = path_z_buf[0..sub_path.len :0];

        const flags: std.posix.O = .{
            .ACCMODE = .RDWR,
            .CREAT = true,
            .TRUNC = true,
            .CLOEXEC = true,
            .NOFOLLOW = true,
            .NONBLOCK = true,
        };
        var fd: std.posix.fd_t = -1;
        while (true) {
            const rc = std.c.openat(dir.handle, path_z.ptr, flags, @as(std.c.mode_t, 0o600));
            if (rc >= 0) {
                fd = @intCast(rc);
                break;
            }
            const err = std.posix.errno(rc);
            if (err == .INTR) continue;
            return error.InvalidRepoPath;
        }
        errdefer _ = std.c.close(fd);
        const file: std.Io.File = .{ .handle = fd, .flags = .{ .nonblocking = false } };
        const st = file.stat(io) catch return error.InvalidRepoPath;
        if (st.kind != .file) return error.InvalidRepoPath;
        while (true) {
            const rc = std.c.fchmod(fd, @as(std.c.mode_t, 0o600));
            if (rc == 0 or std.posix.errno(rc) != .INTR) break;
        }
        return file;
    }
    return dir.createFile(io, sub_path, .{ .read = true, .truncate = true });
}

/// Open a regular file inside `dir` without following symlinks and without blocking on FIFOs.
fn openRegularFileReadOnly(io: std.Io, dir: std.Io.Dir, sub_path: []const u8, not_found_err: anyerror) !std.Io.File {
    if (sub_path.len == 0 or sub_path.len >= std.fs.max_path_bytes) return error.InvalidRepoPath;
    if (builtin.os.tag != .windows) {
        var path_z_buf: [std.fs.max_path_bytes]u8 = undefined;
        @memcpy(path_z_buf[0..sub_path.len], sub_path);
        path_z_buf[sub_path.len] = 0;
        const path_z: [:0]const u8 = path_z_buf[0..sub_path.len :0];

        const flags: std.posix.O = .{
            .ACCMODE = .RDONLY,
            .CLOEXEC = true,
            .NOFOLLOW = true,
            .NONBLOCK = true,
        };
        var fd: std.posix.fd_t = -1;
        while (true) {
            const rc = std.c.openat(dir.handle, path_z.ptr, flags, @as(std.c.mode_t, 0));
            if (rc >= 0) {
                fd = @intCast(rc);
                break;
            }
            const err = std.posix.errno(rc);
            if (err == .INTR) continue;
            if (err == .NOENT) return not_found_err;
            return error.InvalidRepoPath;
        }
        errdefer _ = std.c.close(fd);
        const file: std.Io.File = .{ .handle = fd, .flags = .{ .nonblocking = false } };
        const st = file.stat(io) catch return error.InvalidRepoPath;
        if (st.kind != .file) return error.InvalidRepoPath;
        return file;
    }
    const st = dir.statFile(io, sub_path, .{ .follow_symlinks = false }) catch return not_found_err;
    if (st.kind != .file) return error.InvalidRepoPath;
    return dir.openFile(io, sub_path, .{ .mode = .read_only });
}

fn ensureNotSymlinkDir(io: std.Io, parent: std.Io.Dir, sub_path: []const u8) !void {
    if (parent.statFile(io, sub_path, .{ .follow_symlinks = false })) |st| {
        if (st.kind != .directory) return error.InvalidRepoPath;
    } else |err| switch (err) {
        error.FileNotFound => {},
        else => return error.InvalidRepoPath,
    }
}

pub const PutBlobReceipt = struct {
    blob_id: [32]u8,
    was_new: bool,
    disk_bytes: u64,
};

pub const VerificationReport = struct {
    backup_id: [16]u8,
    backup_ts: hlc.Timestamp,
    shards: u32,
    verified_blobs: u64,
    verified_bytes: u64,
};

pub const BackupRepo = struct {
    allocator: A,
    io: std.Io,
    root_dir: std.Io.Dir,
    manifests_dir: std.Io.Dir,
    blobs_dir: std.Io.Dir,
    repo_ring: ?at_rest_cipher.Keyring = null,
    /// Guards bucket directory creation and `dirty_blob_buckets` during parallel shard uploads (`ZS-316`).
    bucket_lock: std.Io.Mutex = .init,
    dirty_blob_buckets: [256]bool = @splat(false),

    /// Open or initialize a backup repository at `path`. When `kek != null`,
    /// creates or unwraps `<repo>/repo.key` (`BRKEY001`) fail-closed; when `kek == null`,
    /// rejects repositories that contain `repo.key` (`error.MissingEncryptionKey`).
    pub fn openOrInit(a: A, io: std.Io, path: []const u8, kek: ?[32]u8) !BackupRepo {
        return openOrInitWithCipher(a, io, path, kek, .xchacha20_poly1305);
    }

    fn dirHasAnyEntry(io: std.Io, dir: std.Io.Dir) !bool {
        var iter_dir = try dir.openDir(io, ".", .{ .iterate = true });
        defer iter_dir.close(io);
        var it = iter_dir.iterate();
        return (try it.next(io)) != null;
    }

    pub fn openOrInitWithCipher(a: A, io: std.Io, path: []const u8, kek: ?[32]u8, default_alg: at_rest_cipher.Algorithm) !BackupRepo {
        try validateRepoPath(path);
        try ensureNotSymlinkDir(io, std.Io.Dir.cwd(), path);
        var root_dir = try std.Io.Dir.cwd().createDirPathOpen(io, path, .{});
        errdefer root_dir.close(io);
        try ensureNotSymlinkDir(io, root_dir, "manifests");
        var manifests_dir = try root_dir.createDirPathOpen(io, "manifests", .{});
        errdefer manifests_dir.close(io);
        try ensureNotSymlinkDir(io, root_dir, "blobs");
        var blobs_parent = try root_dir.createDirPathOpen(io, "blobs", .{});
        defer blobs_parent.close(io);
        try ensureNotSymlinkDir(io, blobs_parent, "sha256");
        var blobs_dir = try blobs_parent.createDirPathOpen(io, "sha256", .{});
        errdefer blobs_dir.close(io);

        var ring: ?at_rest_cipher.Keyring = null;
        if (openRegularFileReadOnly(io, root_dir, "repo.key", error.FileNotFound)) |kf| {
            defer kf.close(io);
            const master = kek orelse return error.MissingEncryptionKey;
            var wrapped: [at_rest_cipher.wrapped_dek_bytes]u8 = undefined;
            const st = try kf.stat(io);
            if (st.size != wrapped.len) return error.CorruptKeyEnvelope;
            if (try kf.readPositionalAll(io, &wrapped, 0) != wrapped.len) return error.CorruptKeyEnvelope;
            const dek = try at_rest_cipher.unwrapDek(master, &wrapped);
            ring = .{ .primary = dek };
        } else |err| switch (err) {
            error.FileNotFound => {
                if (kek) |master| {
                    // Fail closed if this repository already contains plaintext manifests or blobs
                    // without `repo.key` — never mint `repo.key` into an existing plaintext repo (`ZS-367`).
                    if (try dirHasAnyEntry(io, manifests_dir) or try dirHasAnyEntry(io, blobs_dir)) {
                        return error.PlaintextFileInEncryptedStore;
                    }
                    var dek_bytes: [32]u8 = undefined;
                    defer std.crypto.secureZero(u8, &dek_bytes);
                    try io.randomSecure(&dek_bytes);
                    const chosen_alg: at_rest_cipher.Algorithm = if (default_alg == .plaintext) .xchacha20_poly1305 else default_alg;
                    var dek = at_rest_cipher.ActiveKey{
                        .algorithm = chosen_alg,
                        .key_id = 1,
                        .dek = dek_bytes,
                    };
                    errdefer dek.wipe();
                    const wrapped = try at_rest_cipher.wrapDek(io, master, dek);
                    const tmp_name = "repo.key.tmp";
                    errdefer root_dir.deleteFile(io, tmp_name) catch {};
                    {
                        const tf = try createPrivateFile(io, root_dir, tmp_name);
                        errdefer tf.close(io);
                        try tf.writePositionalAll(io, &wrapped, 0);
                        try durability.file(io, tf);
                        tf.close(io);
                    }
                    try root_dir.rename(tmp_name, root_dir, "repo.key", io);
                    try durability.directory(io, root_dir);
                    ring = .{ .primary = dek };
                }
            },
            else => return err,
        }

        return .{
            .allocator = a,
            .io = io,
            .root_dir = root_dir,
            .manifests_dir = manifests_dir,
            .blobs_dir = blobs_dir,
            .repo_ring = ring,
        };
    }

    /// Open an existing backup repository strictly read-only (never creates directories or `repo.key`).
    pub fn openExisting(a: A, io: std.Io, path: []const u8, kek: ?[32]u8) !BackupRepo {
        try validateRepoPath(path);
        const root_st = std.Io.Dir.cwd().statFile(io, path, .{ .follow_symlinks = false }) catch return error.RepoNotFound;
        if (root_st.kind != .directory) return error.InvalidRepoPath;
        var root_dir = std.Io.Dir.cwd().openDir(io, path, .{}) catch return error.RepoNotFound;
        errdefer root_dir.close(io);
        try ensureNotSymlinkDir(io, root_dir, "manifests");
        var manifests_dir = root_dir.openDir(io, "manifests", .{}) catch return error.RepoNotFound;
        errdefer manifests_dir.close(io);
        try ensureNotSymlinkDir(io, root_dir, "blobs");
        var blobs_parent = root_dir.openDir(io, "blobs", .{}) catch return error.RepoNotFound;
        defer blobs_parent.close(io);
        try ensureNotSymlinkDir(io, blobs_parent, "sha256");
        var blobs_dir = blobs_parent.openDir(io, "sha256", .{}) catch return error.RepoNotFound;
        errdefer blobs_dir.close(io);

        var ring: ?at_rest_cipher.Keyring = null;
        if (openRegularFileReadOnly(io, root_dir, "repo.key", error.FileNotFound)) |kf| {
            defer kf.close(io);
            const master = kek orelse return error.MissingEncryptionKey;
            var wrapped: [at_rest_cipher.wrapped_dek_bytes]u8 = undefined;
            const st = try kf.stat(io);
            if (st.size != wrapped.len) return error.CorruptKeyEnvelope;
            if (try kf.readPositionalAll(io, &wrapped, 0) != wrapped.len) return error.CorruptKeyEnvelope;
            const dek = try at_rest_cipher.unwrapDek(master, &wrapped);
            ring = .{ .primary = dek };
        } else |err| switch (err) {
            error.FileNotFound => {
                // Fail closed when an encrypted node opens an existing repo lacking `repo.key`
                // (prevents attacker `repo.key` deletion from downgrading verify/restore to plaintext, `ZS-367`).
                if (kek != null) return error.PlaintextFileInEncryptedStore;
            },
            else => return err,
        }

        return .{
            .allocator = a,
            .io = io,
            .root_dir = root_dir,
            .manifests_dir = manifests_dir,
            .blobs_dir = blobs_dir,
            .repo_ring = ring,
        };
    }

    pub fn deinit(self: *BackupRepo) void {
        if (self.repo_ring) |*r| {
            r.wipe();
        }
        self.blobs_dir.close(self.io);
        self.manifests_dir.close(self.io);
        self.root_dir.close(self.io);
        self.* = undefined;
    }

    pub fn primaryKey(self: *const BackupRepo) ?at_rest_cipher.ActiveKey {
        return if (self.repo_ring) |r| r.primary else null;
    }

    pub fn hasBlob(self: *const BackupRepo, blob_id: [32]u8, expected_raw_len: u64) bool {
        var hex_buf: [64]u8 = undefined;
        const hex = encodeHex(32, blob_id, &hex_buf);
        ensureNotSymlinkDir(self.io, self.blobs_dir, hex[0..2]) catch return false;
        var rel_buf: [96]u8 = undefined;
        const rel = std.fmt.bufPrint(&rel_buf, "{s}/{s}.blob", .{ hex[0..2], hex }) catch return false;
        const st = self.blobs_dir.statFile(self.io, rel, .{ .follow_symlinks = false }) catch return false;
        if (st.kind != .file) return false;
        const exp = expectedBlobDiskSize(self.repo_ring != null, expected_raw_len) orelse return false;
        return st.size == exp;
    }

    pub fn putBlobIfMissing(self: *BackupRepo, plain_chunk: []const u8) !PutBlobReceipt {
        const blob_id = computeBlobId(self.primaryKey(), plain_chunk);
        return self.putBlobWithKnownId(blob_id, plain_chunk);
    }

    /// Bounded-RAM streaming content-addressed blob writer (`ZS-318`).
    /// Streams plaintext or 64 KiB `BREAT001` encrypted chunks directly to a private `0o600`
    /// `.tmp` file, incrementally verifies `SHA-256` / keyed `HMAC-SHA256` against `blob_id`
    /// before `fsync` + atomic `rename`, and cleans up `.tmp` fail-closed on any mismatch or error.
    pub const BlobStream = struct {
        repo: *BackupRepo,
        blob_id: [32]u8,
        expected_raw_len: u64,
        written_raw: u64 = 0,
        sub_dir: std.Io.Dir,
        final_name_buf: [72]u8 = undefined,
        final_name_len: usize = 0,
        tmp_name_buf: [96]u8 = undefined,
        tmp_name_len: usize = 0,
        file: ?std.Io.File = null,
        enc_writer: ?at_rest_cipher.DeterministicBlobStreamWriter = null,
        plain_hasher: ?Sha256 = null,
        verify_hmac: ?HmacSha256 = null,
        already_exists: bool = false,
        committed: bool = false,

        pub fn write(self: *BlobStream, plain_chunk: []const u8) !void {
            if (self.committed) return error.CorruptBackupBlob;
            if (plain_chunk.len > self.expected_raw_len - self.written_raw) {
                return error.CorruptBackupBlob;
            }
            if (self.already_exists) {
                if (self.verify_hmac) |*vh| {
                    vh.update(plain_chunk);
                } else if (self.plain_hasher) |*ph| {
                    ph.update(plain_chunk);
                }
            } else if (self.enc_writer) |*ew| {
                ew.write(plain_chunk) catch |err| {
                    return if (err == error.CorruptEncryptedEnvelope) error.CorruptBackupBlob else err;
                };
            } else {
                self.plain_hasher.?.update(plain_chunk);
                if (plain_chunk.len > 0) {
                    try self.file.?.writePositionalAll(self.repo.io, plain_chunk, self.written_raw);
                }
            }
            self.written_raw += plain_chunk.len;
        }

        pub fn finish(self: *BlobStream) !PutBlobReceipt {
            if (self.committed or self.written_raw != self.expected_raw_len) {
                return error.CorruptBackupBlob;
            }
            if (self.already_exists) {
                var actual_id: [32]u8 = undefined;
                if (self.verify_hmac) |*vh| {
                    vh.final(&actual_id);
                } else if (self.plain_hasher) |*ph| {
                    ph.final(&actual_id);
                } else return error.CorruptBackupBlob;
                if (!std.crypto.timing_safe.eql([32]u8, actual_id, self.blob_id)) {
                    return error.CorruptBackupBlob;
                }
                const exp_disk = expectedBlobDiskSize(self.repo.repo_ring != null, self.expected_raw_len) orelse return error.CorruptBackupBlob;
                self.committed = true;
                return .{
                    .blob_id = self.blob_id,
                    .was_new = false,
                    .disk_bytes = exp_disk,
                };
            }

            const disk_bytes: u64 = if (self.enc_writer) |*ew| blk_enc: {
                break :blk_enc ew.finish(self.blob_id) catch |err| {
                    return if (err == error.CorruptEncryptedEnvelope) error.CorruptBackupBlob else err;
                };
            } else blk_plain: {
                var actual_id: [32]u8 = undefined;
                self.plain_hasher.?.final(&actual_id);
                if (!std.crypto.timing_safe.eql([32]u8, actual_id, self.blob_id)) {
                    return error.CorruptBackupBlob;
                }
                break :blk_plain self.expected_raw_len;
            };

            const f = self.file orelse return error.CorruptBackupBlob;
            try durability.file(self.repo.io, f);
            f.close(self.repo.io);
            self.file = null;

            const tmp_name = self.tmp_name_buf[0..self.tmp_name_len];
            const final_name = self.final_name_buf[0..self.final_name_len];
            try self.sub_dir.rename(tmp_name, self.sub_dir, final_name, self.repo.io);
            self.committed = true;

            // Defer subdirectory `fsync` to `syncDirtyBlobBuckets()` before `writeManifest`
            // (coalescing <= 256 bucket syncs instead of 1 directory `F_FULLFSYNC` per 4 MiB chunk).
            self.repo.bucket_lock.lockUncancelable(self.repo.io);
            self.repo.dirty_blob_buckets[self.blob_id[0]] = true;
            self.repo.bucket_lock.unlock(self.repo.io);

            return .{ .blob_id = self.blob_id, .was_new = true, .disk_bytes = disk_bytes };
        }

        pub fn deinit(self: *BlobStream) void {
            if (self.enc_writer) |*ew| ew.deinit();
            if (self.plain_hasher) |*ph| std.crypto.secureZero(u8, std.mem.asBytes(ph));
            if (self.verify_hmac) |*vh| std.crypto.secureZero(u8, std.mem.asBytes(vh));
            if (self.file) |f| {
                f.close(self.repo.io);
                self.file = null;
            }
            if (!self.committed and !self.already_exists and self.tmp_name_len > 0) {
                self.sub_dir.deleteFile(self.repo.io, self.tmp_name_buf[0..self.tmp_name_len]) catch {};
            }
            self.sub_dir.close(self.repo.io);
            self.* = undefined;
        }
    };

    pub fn beginBlobStream(self: *BackupRepo, blob_id: [32]u8, expected_raw_len: u64) !BlobStream {
        var hex_buf: [64]u8 = undefined;
        const hex = encodeHex(32, blob_id, &hex_buf);
        var sub_dir = blk_dir: {
            self.bucket_lock.lockUncancelable(self.io);
            defer self.bucket_lock.unlock(self.io);
            try ensureNotSymlinkDir(self.io, self.blobs_dir, hex[0..2]);
            break :blk_dir try self.blobs_dir.createDirPathOpen(self.io, hex[0..2], .{});
        };
        errdefer sub_dir.close(self.io);

        var out = BlobStream{
            .repo = self,
            .blob_id = blob_id,
            .expected_raw_len = expected_raw_len,
            .sub_dir = sub_dir,
        };
        const final_name = std.fmt.bufPrint(&out.final_name_buf, "{s}.blob", .{hex}) catch unreachable;
        out.final_name_len = final_name.len;

        const exp_disk = expectedBlobDiskSize(self.repo_ring != null, expected_raw_len) orelse return error.CorruptBackupBlob;
        if (sub_dir.statFile(self.io, final_name, .{ .follow_symlinks = false })) |st| {
            if (st.kind != .file) return error.InvalidRepoPath;
            if (st.size == exp_disk) {
                out.already_exists = true;
                if (self.repo_ring) |ring| {
                    var id_key = ring.primary.deriveSubkey("zs-backup-blob-id-v1");
                    defer std.crypto.secureZero(u8, &id_key);
                    out.verify_hmac = HmacSha256.init(&id_key);
                } else {
                    var ph = Sha256.init(.{});
                    ph.update("ZSBCK-BLOB-V1\x00");
                    out.plain_hasher = ph;
                }
                return out;
            }
        } else |_| {}

        var rand_bytes: [8]u8 = undefined;
        try self.io.randomSecure(&rand_bytes);
        var rand_hex: [16]u8 = undefined;
        _ = encodeHex(8, rand_bytes, &rand_hex);
        const tmp_name = std.fmt.bufPrint(&out.tmp_name_buf, "{s}.blob.{s}.tmp", .{ hex, rand_hex }) catch unreachable;
        out.tmp_name_len = tmp_name.len;
        errdefer sub_dir.deleteFile(self.io, tmp_name) catch {};

        const f = try createPrivateFile(self.io, sub_dir, tmp_name);
        errdefer f.close(self.io);
        out.file = f;

        if (self.repo_ring) |ring| {
            out.enc_writer = try at_rest_cipher.DeterministicBlobStreamWriter.init(
                self.allocator,
                self.io,
                f,
                ring.primary,
                blob_id,
                expected_raw_len,
            );
        } else {
            var ph = Sha256.init(.{});
            ph.update("ZSBCK-BLOB-V1\x00");
            out.plain_hasher = ph;
        }
        return out;
    }

    pub fn putBlobWithKnownId(self: *BackupRepo, blob_id: [32]u8, plain_chunk: []const u8) !PutBlobReceipt {
        var stream = try self.beginBlobStream(blob_id, plain_chunk.len);
        defer stream.deinit();
        try stream.write(plain_chunk);
        return stream.finish();
    }

    fn syncDirtyBlobBuckets(self: *BackupRepo) !void {
        var snapshot: [256]bool = undefined;
        self.bucket_lock.lockUncancelable(self.io);
        snapshot = self.dirty_blob_buckets;
        self.dirty_blob_buckets = @splat(false);
        self.bucket_lock.unlock(self.io);

        var synced_through: usize = 0;
        var root_synced = false;
        errdefer {
            self.bucket_lock.lockUncancelable(self.io);
            const start = if (root_synced) synced_through else 0;
            for (snapshot[start..], start..) |is_dirty, idx| {
                if (is_dirty) self.dirty_blob_buckets[idx] = true;
            }
            self.bucket_lock.unlock(self.io);
        }

        var any = false;
        for (snapshot, 0..) |is_dirty, bucket_idx| {
            synced_through = bucket_idx;
            if (!is_dirty) continue;
            any = true;
            var hex_b: [2]u8 = undefined;
            _ = encodeHex(1, .{@intCast(bucket_idx)}, &hex_b);
            var sub_dir = try self.blobs_dir.openDir(self.io, &hex_b, .{});
            defer sub_dir.close(self.io);
            try durability.directory(self.io, sub_dir);
            synced_through = bucket_idx + 1;
        }
        if (any) {
            try durability.directory(self.io, self.blobs_dir);
        }
        root_synced = true;
    }

    /// Bounded-RAM streaming content-addressed blob reader (`ZS-355`).
    /// Streams plaintext or 64 KiB `BREAT001` encrypted chunks directly from disk while
    /// authenticating AEAD and incrementally verifying `SHA-256` / keyed `HMAC-SHA256`
    /// against `blob_id` in `finish()` (supports arbitrary >512 MiB / >4 GiB state blobs).
    pub const BlobReader = struct {
        io: std.Io,
        file: std.Io.File,
        expected_raw_len: u64,
        read_raw: u64 = 0,
        blob_id: [32]u8,
        enc_reader: ?at_rest_cipher.ZseatStreamReader = null,
        plain_hasher: ?Sha256 = null,
        plain_buf: [64 * 1024]u8 = undefined,
        plain_pos: usize = 0,
        plain_len: usize = 0,
        plain_file_pos: u64 = 0,
        finished: bool = false,

        pub fn read(self: *BlobReader, dst: []u8) !usize {
            if (dst.len == 0) return 0;
            if (self.enc_reader) |*er| {
                const n = er.read(dst) catch |err| return if (err == error.OutOfMemory) error.OutOfMemory else error.CorruptBackupBlob;
                self.read_raw += n;
                return n;
            }
            if (self.plain_pos == self.plain_len) {
                if (self.plain_file_pos >= self.expected_raw_len) return 0;
                const rem = self.expected_raw_len - self.plain_file_pos;
                const want: usize = @intCast(@min(rem, self.plain_buf.len));
                const got = try self.file.readPositionalAll(self.io, self.plain_buf[0..want], self.plain_file_pos);
                if (got != want) return error.CorruptBackupBlob;
                self.plain_hasher.?.update(self.plain_buf[0..got]);
                self.plain_file_pos += got;
                self.plain_pos = 0;
                self.plain_len = got;
            }
            const take = @min(dst.len, self.plain_len - self.plain_pos);
            @memcpy(dst[0..take], self.plain_buf[self.plain_pos .. self.plain_pos + take]);
            self.plain_pos += take;
            self.read_raw += take;
            return take;
        }

        pub fn finish(self: *BlobReader) !void {
            if (self.finished) return;
            if (self.read_raw != self.expected_raw_len) return error.CorruptBackupBlob;
            if (self.enc_reader) |*er| {
                er.finish() catch |err| return if (err == error.OutOfMemory) error.OutOfMemory else error.CorruptBackupBlob;
            } else {
                if (self.plain_pos != self.plain_len or self.plain_file_pos != self.expected_raw_len) {
                    return error.CorruptBackupBlob;
                }
                var actual: [32]u8 = undefined;
                self.plain_hasher.?.final(&actual);
                if (!std.crypto.timing_safe.eql([32]u8, actual, self.blob_id)) {
                    return error.CorruptBackupBlob;
                }
            }
            self.finished = true;
        }

        pub fn deinit(self: *BlobReader) void {
            if (self.enc_reader) |*er| er.deinit();
            if (self.plain_hasher) |*ph| std.crypto.secureZero(u8, std.mem.asBytes(ph));
            std.crypto.secureZero(u8, &self.plain_buf);
            self.file.close(self.io);
            self.* = undefined;
        }
    };

    pub fn openBlobReader(self: *const BackupRepo, a: A, blob_id: [32]u8, expected_raw_len: u64) !BlobReader {
        var hex_buf: [64]u8 = undefined;
        const hex = encodeHex(32, blob_id, &hex_buf);
        try ensureNotSymlinkDir(self.io, self.blobs_dir, hex[0..2]);
        var rel_buf: [96]u8 = undefined;
        const rel = std.fmt.bufPrint(&rel_buf, "{s}/{s}.blob", .{ hex[0..2], hex }) catch unreachable;

        const f = try openRegularFileReadOnly(self.io, self.blobs_dir, rel, error.MissingBackupBlob);
        errdefer f.close(self.io);
        const exp_disk = expectedBlobDiskSize(self.repo_ring != null, expected_raw_len) orelse return error.CorruptBackupBlob;
        const st = try f.stat(self.io);
        if (st.size != exp_disk) return error.CorruptBackupBlob;

        if (self.repo_ring) |ring| {
            const er = at_rest_cipher.ZseatStreamReader.initDeterministicBlob(
                a,
                self.io,
                f,
                st.size,
                ring,
                blob_id,
                expected_raw_len,
            ) catch |err| return if (err == error.OutOfMemory) error.OutOfMemory else error.CorruptBackupBlob;
            return .{
                .io = self.io,
                .file = f,
                .expected_raw_len = expected_raw_len,
                .blob_id = blob_id,
                .enc_reader = er,
            };
        }

        if (st.size != expected_raw_len) return error.CorruptBackupBlob;
        var ph = Sha256.init(.{});
        ph.update("ZSBCK-BLOB-V1\x00");
        return .{
            .io = self.io,
            .file = f,
            .expected_raw_len = expected_raw_len,
            .blob_id = blob_id,
            .plain_hasher = ph,
        };
    }

    pub fn readAndVerifyBlobAlloc(self: *const BackupRepo, a: A, blob_id: [32]u8, expected_raw_len: usize) ![]u8 {
        var hex_buf: [64]u8 = undefined;
        const hex = encodeHex(32, blob_id, &hex_buf);
        try ensureNotSymlinkDir(self.io, self.blobs_dir, hex[0..2]);
        var rel_buf: [96]u8 = undefined;
        const rel = std.fmt.bufPrint(&rel_buf, "{s}/{s}.blob", .{ hex[0..2], hex }) catch unreachable;

        const f = try openRegularFileReadOnly(self.io, self.blobs_dir, rel, error.MissingBackupBlob);
        defer f.close(self.io);
        const exp_disk = expectedBlobDiskSize(self.repo_ring != null, expected_raw_len) orelse return error.CorruptBackupBlob;
        const st = try f.stat(self.io);
        if (st.size != exp_disk) return error.CorruptBackupBlob;

        if (self.repo_ring) |ring| {
            // Stream 64 KiB `BREAT001` chunks directly from `f` into `plain` (zero `disk_buf`
            // allocation), authenticating AEAD AND verifying `hmacBlobId` against the exact
            // `ActiveKey` matching `header.key_id` (supporting key rotation).
            return at_rest_cipher.decryptZseatDeterministicBlobFromFileAlloc(
                a,
                self.io,
                f,
                st.size,
                ring,
                blob_id,
                expected_raw_len,
            ) catch |err| return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
                else => error.CorruptBackupBlob,
            };
        }

        const disk_len = std.math.cast(usize, exp_disk) orelse return error.CorruptBackupBlob;
        if (disk_len != expected_raw_len) return error.CorruptBackupBlob;
        const plain = try a.alloc(u8, disk_len);
        errdefer a.free(plain);
        if (try f.readPositionalAll(self.io, plain, 0) != disk_len) return error.CorruptBackupBlob;
        const actual_id = computePlainBlobId(plain);
        if (!std.crypto.timing_safe.eql([32]u8, actual_id, blob_id)) return error.CorruptBackupBlob;
        return plain;
    }

    pub fn writeManifest(self: *BackupRepo, manifest: Manifest) !void {
        try self.syncDirtyBlobBuckets();
        const inner = try manifest.encodeInner(self.allocator);
        defer {
            std.crypto.secureZero(u8, inner);
            self.allocator.free(inner);
        }

        var enc_owned: ?[]u8 = null;
        defer if (enc_owned) |eb| self.allocator.free(eb);
        const payload: []const u8 = if (self.repo_ring) |ring| blk: {
            const ctx = at_rest_cipher.hashContextTag("BRBCK001-MANIFEST", &manifest.backup_id);
            enc_owned = try at_rest_cipher.encryptZseatRandomAlloc(self.allocator, self.io, ring.primary, ctx, inner);
            break :blk enc_owned.?;
        } else inner;
        if (payload.len > max_manifest_bytes) return error.ManifestTooLarge;

        const total_len = outer_header_bytes + payload.len + outer_trailer_bytes;
        const wire_bytes = try self.allocator.alloc(u8, total_len);
        defer self.allocator.free(wire_bytes);

        @memcpy(wire_bytes[0..8], manifest_magic);
        std.mem.writeInt(u32, wire_bytes[8..12], format_version, .little);
        wire_bytes[12] = @intFromBool(self.repo_ring != null);
        wire_bytes[13] = 0;
        wire_bytes[14] = 0;
        wire_bytes[15] = 0;
        std.mem.writeInt(u32, wire_bytes[16..20], @intCast(payload.len), .little);
        @memcpy(wire_bytes[outer_header_bytes .. outer_header_bytes + payload.len], payload);

        var digest: [32]u8 = undefined;
        Sha256.hash(wire_bytes[0 .. outer_header_bytes + payload.len], &digest, .{});
        @memcpy(wire_bytes[outer_header_bytes + payload.len ..][0..32], &digest);

        var id_hex: [32]u8 = undefined;
        _ = encodeHex(16, manifest.backup_id, &id_hex);
        var tmp_buf: [64]u8 = undefined;
        const tmp_name = std.fmt.bufPrint(&tmp_buf, "{s}.brbck.tmp", .{id_hex}) catch unreachable;
        var final_buf: [64]u8 = undefined;
        const final_name = std.fmt.bufPrint(&final_buf, "{s}.brbck", .{id_hex}) catch unreachable;

        errdefer self.manifests_dir.deleteFile(self.io, tmp_name) catch {};
        {
            const f = try createPrivateFile(self.io, self.manifests_dir, tmp_name);
            errdefer f.close(self.io);
            try f.writePositionalAll(self.io, wire_bytes, 0);
            try durability.file(self.io, f);
            f.close(self.io);
        }
        try self.manifests_dir.rename(tmp_name, self.manifests_dir, final_name, self.io);
        try durability.directory(self.io, self.manifests_dir);

        // Update `latest` pointer atomically.
        var latest_line: [33]u8 = undefined;
        @memcpy(latest_line[0..32], &id_hex);
        latest_line[32] = '\n';
        const ltmp = "latest.tmp";
        errdefer self.root_dir.deleteFile(self.io, ltmp) catch {};
        {
            const lf = try createPrivateFile(self.io, self.root_dir, ltmp);
            errdefer lf.close(self.io);
            try lf.writePositionalAll(self.io, &latest_line, 0);
            try durability.file(self.io, lf);
            lf.close(self.io);
        }
        try self.root_dir.rename(ltmp, self.root_dir, "latest", self.io);
        try durability.directory(self.io, self.root_dir);
    }

    pub fn resolveLatestBackupId(self: *const BackupRepo) ![16]u8 {
        const lf = try openRegularFileReadOnly(self.io, self.root_dir, "latest", error.BackupNotFound);
        defer lf.close(self.io);
        var buf: [64]u8 = undefined;
        const n = try lf.readPositionalAll(self.io, &buf, 0);
        const trimmed = std.mem.trim(u8, buf[0..n], " \t\r\n");
        return decodeHex(16, trimmed) catch return error.CorruptBackupManifest;
    }

    pub fn readManifest(self: *const BackupRepo, a: A, requested_id: ?[16]u8) !Manifest {
        const bid = requested_id orelse try self.resolveLatestBackupId();
        var id_hex: [32]u8 = undefined;
        _ = encodeHex(16, bid, &id_hex);
        var name_buf: [64]u8 = undefined;
        const name = std.fmt.bufPrint(&name_buf, "{s}.brbck", .{id_hex}) catch unreachable;

        const f = try openRegularFileReadOnly(self.io, self.manifests_dir, name, error.BackupNotFound);
        defer f.close(self.io);
        const st = try f.stat(self.io);
        if (st.size < outer_header_bytes + outer_trailer_bytes or st.size > outer_header_bytes + max_manifest_bytes + outer_trailer_bytes) {
            return error.CorruptBackupManifest;
        }
        const flen: usize = @intCast(st.size);
        const raw = try a.alloc(u8, flen);
        defer a.free(raw);
        if (try f.readPositionalAll(self.io, raw, 0) != flen) return error.CorruptBackupManifest;

        if (!std.mem.eql(u8, raw[0..8], manifest_magic)) return error.CorruptBackupManifest;
        if (std.mem.readInt(u32, raw[8..12], .little) != format_version) return error.UnsupportedBackupVersion;
        const encrypted = switch (raw[12]) {
            0 => false,
            1 => true,
            else => return error.CorruptBackupManifest,
        };
        if (raw[13] != 0 or raw[14] != 0 or raw[15] != 0) return error.CorruptBackupManifest;
        const payload_len = std.mem.readInt(u32, raw[16..20], .little);
        if (outer_header_bytes + payload_len + outer_trailer_bytes != flen) return error.CorruptBackupManifest;

        var expected_sha: [32]u8 = undefined;
        Sha256.hash(raw[0 .. outer_header_bytes + payload_len], &expected_sha, .{});
        if (!std.crypto.timing_safe.eql([32]u8, expected_sha, raw[outer_header_bytes + payload_len ..][0..32].*)) {
            return error.CorruptBackupManifest;
        }

        const payload = raw[outer_header_bytes .. outer_header_bytes + payload_len];
        if (encrypted) {
            const ring = self.repo_ring orelse return error.MissingEncryptionKey;
            const ctx = at_rest_cipher.hashContextTag("BRBCK001-MANIFEST", &bid);
            const inner = at_rest_cipher.decryptZseatAlloc(a, ring, ctx, payload) catch |err| return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
                else => error.CorruptBackupManifest,
            };
            defer {
                std.crypto.secureZero(u8, inner);
                a.free(inner);
            }
            var m = try Manifest.decodeInner(a, inner);
            errdefer m.deinit(a);
            if (!std.mem.eql(u8, &m.backup_id, &bid)) return error.CorruptBackupManifest;
            return m;
        } else {
            if (self.repo_ring != null) return error.CorruptBackupManifest;
            var m = try Manifest.decodeInner(a, payload);
            errdefer m.deinit(a);
            if (!std.mem.eql(u8, &m.backup_id, &bid)) return error.CorruptBackupManifest;
            return m;
        }
    }

    pub const ListedManifest = struct {
        backup_id: [16]u8,
        parent_backup_id: ?[16]u8,
        domain: [16]u8,
        backup_ts: hlc.Timestamp,
        created_unix_ns: u64,
        meta_epoch: u64,
        shards: u32,
        total_blobs: u64,
        total_bytes: u64,
        new_bytes: u64,
        encrypted: bool,
        kinds: [][]u8,

        pub fn deinit(self: *ListedManifest, a: A) void {
            for (self.kinds) |k| a.free(k);
            a.free(self.kinds);
            self.* = undefined;
        }
    };

    /// Enumerate and cryptographically authenticate all `manifests/<32-hex>.brbck`
    /// manifests in this repository, sorted newest-first (`created_unix_ns`, `backup_ts`).
    pub fn listManifests(self: *const BackupRepo, a: A) ![]ListedManifest {
        // Anchor iteration strictly on the already-validated `manifests_dir` fd (zero symlink TOCTOU).
        var iter_dir = try self.manifests_dir.openDir(self.io, ".", .{ .iterate = true });
        defer iter_dir.close(self.io);

        var list: std.ArrayList(ListedManifest) = .empty;
        errdefer {
            for (list.items) |*item| item.deinit(a);
            list.deinit(a);
        }

        const encrypted = self.repo_ring != null;
        var it = iter_dir.iterate();
        while (try it.next(self.io)) |ent| {
            if (!std.mem.endsWith(u8, ent.name, ".brbck")) continue;
            var kind = ent.kind;
            if (kind == .unknown) {
                const st = iter_dir.statFile(self.io, ent.name, .{ .follow_symlinks = false }) catch |err| switch (err) {
                    error.FileNotFound => continue,
                    else => return err,
                };
                kind = st.kind;
            }
            if (kind == .sym_link) return error.InvalidRepoPath;
            if (kind != .file) continue;
            const stem = ent.name[0 .. ent.name.len - ".brbck".len];
            const bid = decodeHex(16, stem) catch continue;

            var m = try self.readManifest(a, bid);
            defer m.deinit(a);

            var kinds = try a.alloc([]u8, m.schemas.len);
            var built_k: usize = 0;
            errdefer {
                for (kinds[0..built_k]) |k| a.free(k);
                a.free(kinds);
            }
            for (m.schemas) |s| {
                kinds[built_k] = try a.dupe(u8, s.kind);
                built_k += 1;
            }
            std.mem.sort([]u8, kinds, {}, struct {
                fn less(_: void, x: []u8, y: []u8) bool {
                    return std.mem.lessThan(u8, x, y);
                }
            }.less);

            try list.append(a, .{
                .backup_id = m.backup_id,
                .parent_backup_id = m.parent_backup_id,
                .domain = m.domain,
                .backup_ts = m.backup_ts,
                .created_unix_ns = m.created_unix_ns,
                .meta_epoch = m.meta_epoch,
                .shards = @intCast(m.shards.len),
                .total_blobs = m.total_blobs,
                .total_bytes = m.total_bytes,
                .new_bytes = m.new_bytes,
                .encrypted = encrypted,
                .kinds = kinds,
            });
        }

        std.mem.sort(ListedManifest, list.items, {}, struct {
            fn less(_: void, x: ListedManifest, y: ListedManifest) bool {
                if (x.created_unix_ns != y.created_unix_ns) return x.created_unix_ns > y.created_unix_ns;
                if (x.backup_ts != y.backup_ts) return x.backup_ts > y.backup_ts;
                return std.mem.order(u8, &x.backup_id, &y.backup_id) == .gt;
            }
        }.less);
        return list.toOwnedSlice(a);
    }

    pub fn verifyBackup(self: *const BackupRepo, a: A, expected_domain: ?[16]u8, requested_id: ?[16]u8) !VerificationReport {
        return self.verifyBackupFull(a, expected_domain, requested_id, null, &.{});
    }

    /// Cryptographically and semantically verify the manifest, schemas, shard range coverage,
    /// full `BRSHARD2` checkpoints (never skipping per-shard `shard_id` / `BodyRef` validation
    /// on duplicate `state_blob_id`s), and `BRBODY02` block integrity across all `.brb` chunks.
    pub fn verifyBackupFull(
        self: *const BackupRepo,
        a: A,
        expected_domain: ?[16]u8,
        requested_id: ?[16]u8,
        native_env_opt: ?*@import("../../runtime/environment.zig").Environment,
        providers: []const @import("wimble_kernel").analysis.analyzer.Provider,
    ) !VerificationReport {
        const ShardState = @import("../shard/shard_state.zig").ShardState;
        const body_store_mod = @import("../shard/body_store.zig");
        const schema_def = @import("../cluster/schema_def.zig");
        const Crc32 = @import("wimble_kernel").storage.checksum.Crc32;

        var m = try self.readManifest(a, requested_id);
        defer m.deinit(a);
        if (expected_domain) |dom| {
            if (!std.mem.eql(u8, &m.domain, &dom)) return error.WrongDomain;
        }

        // 1. Validate unique schemas & decode `BRSCHM01` + fingerprint when `native_env_opt` is provided.
        for (m.schemas, 0..) |se, si| {
            if (se.kind.len == 0 or se.schema_bytes.len == 0) return error.CorruptBackupManifest;
            for (m.schemas[0..si]) |prev| {
                if (std.mem.eql(u8, prev.kind, se.kind)) return error.CorruptBackupManifest;
            }
            if (native_env_opt) |nenv| {
                const dec_s = schema_def.Definition.decodeSingleSchema(nenv, se.schema_bytes, providers) catch |err| {
                    return switch (err) {
                        error.OutOfMemory => error.OutOfMemory,
                        else => error.CorruptBackupManifest,
                    };
                };
                defer dec_s.release();
                if (!std.mem.eql(u8, dec_s.kind, se.kind) or
                    !std.mem.eql(u8, &dec_s.fingerprint, &se.fingerprint))
                {
                    return error.CorruptBackupManifest;
                }
            }
        }

        // 2. Validate unique `shard_id`s, schema presence, and full `[0 .. maxInt(u64)]` range coverage per kind.
        var shard_kinds: std.ArrayList([]const u8) = .empty;
        defer shard_kinds.deinit(a);
        for (m.shards, 0..) |sh, idx| {
            if (sh.shard_id == 0 or sh.kind.len == 0 or sh.range_first > sh.range_last) {
                return error.CorruptBackupManifest;
            }
            for (m.shards[0..idx]) |prev| {
                if (prev.shard_id == sh.shard_id) return error.CorruptBackupManifest;
            }
            if (m.schemas.len != 0 or native_env_opt != null) {
                var has_schema = false;
                for (m.schemas) |se| {
                    if (std.mem.eql(u8, se.kind, sh.kind)) {
                        has_schema = true;
                        break;
                    }
                }
                if (!has_schema) return error.CorruptBackupManifest;
            }
            var seen_k = false;
            for (shard_kinds.items) |k| if (std.mem.eql(u8, k, sh.kind)) {
                seen_k = true;
                break;
            };
            if (!seen_k) try shard_kinds.append(a, sh.kind);
        }

        const RangePair = struct { first: u64, last: u64 };
        var ranges: std.ArrayList(RangePair) = .empty;
        defer ranges.deinit(a);
        for (shard_kinds.items) |kind| {
            ranges.clearRetainingCapacity();
            for (m.shards) |sh| {
                if (std.mem.eql(u8, sh.kind, kind)) {
                    try ranges.append(a, .{ .first = sh.range_first, .last = sh.range_last });
                }
            }
            std.mem.sort(RangePair, ranges.items, {}, struct {
                fn less(_: void, x: RangePair, y: RangePair) bool {
                    return x.first < y.first;
                }
            }.less);
            if (ranges.items.len == 0 or ranges.items[0].first != 0 or ranges.items[ranges.items.len - 1].last != std.math.maxInt(u64)) {
                return error.CorruptBackupManifest;
            }
            for (1..ranges.items.len) |ri| {
                if (ranges.items[ri - 1].last == std.math.maxInt(u64) or ranges.items[ri].first != ranges.items[ri - 1].last + 1) {
                    return error.CorruptBackupManifest;
                }
            }
        }

        var verified_blobs: std.AutoHashMapUnmanaged([32]u8, u64) = .empty;
        defer verified_blobs.deinit(a);

        const BlockKey = struct { part_id: u32, block_offset: u32 };
        var valid_blocks: std.AutoHashMapUnmanaged(BlockKey, u32) = .empty;
        defer valid_blocks.deinit(a);

        var total_bytes: u64 = 0;
        for (m.shards) |sh| {
            valid_blocks.clearRetainingCapacity();

            // ALWAYS stream-decode `ShardState` for EVERY shard (even if `state_blob_id` was seen earlier!)
            // so duplicate `state_blob_id` across two different `shard_id`s is ALWAYS caught with bounded RAM!
            var state_reader = try self.openBlobReader(a, sh.state_blob_id, sh.state_raw_len);
            defer state_reader.deinit();
            var decoded_st = ShardState.readCheckpointStream(a, &state_reader) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.CorruptBackupBlob,
            };
            defer decoded_st.deinit();
            try state_reader.finish();
            if (decoded_st.shard_id != sh.shard_id or decoded_st.live_count != sh.live_count) {
                return error.CorruptBackupBlob;
            }
            if (!verified_blobs.contains(sh.state_blob_id)) {
                try verified_blobs.put(a, sh.state_blob_id, sh.state_raw_len);
                total_bytes += sh.state_raw_len;
            }

            for (sh.parts, 0..) |p, pidx| {
                for (sh.parts[0..pidx]) |prev_p| {
                    if (prev_p.part_id == p.part_id) return error.CorruptBackupManifest;
                }
                var sum_chunks: u64 = 0;
                for (p.chunks) |c| {
                    if (c.raw_len == 0 or c.raw_len > canonical_chunk_bytes) return error.CorruptBackupManifest;
                    sum_chunks += c.raw_len;
                }
                if (sum_chunks != p.total_bytes) return error.CorruptBackupManifest;

                // Stream chunks through a rolling `BRBODY02` block verifier (bounded memory,
                // verifying magic, canonical `mode=0` header, Zstd decompression, and CRC32C!).
                var carry: std.ArrayList(u8) = .empty;
                defer {
                    std.crypto.secureZero(u8, carry.items);
                    carry.deinit(a);
                }
                var blk_file_off: u64 = 0;
                for (p.chunks) |c| {
                    const cb = try self.readAndVerifyBlobAlloc(a, c.blob_id, c.raw_len);
                    defer {
                        std.crypto.secureZero(u8, cb);
                        a.free(cb);
                    }
                    if (!verified_blobs.contains(c.blob_id)) {
                        try verified_blobs.put(a, c.blob_id, c.raw_len);
                        total_bytes += c.raw_len;
                    }
                    try carry.appendSlice(a, cb);

                    var consumed: usize = 0;
                    while (carry.items.len - consumed >= body_store_mod.block_header_bytes) {
                        const rem = carry.items[consumed..];
                        if (blk_file_off > std.math.maxInt(u32)) return error.CorruptBackupBlob;
                        const hdr = body_store_mod.BodyStore.parseCanonicalBlockHeader(rem[0..body_store_mod.block_header_bytes]) catch return error.CorruptBackupBlob;
                        const need = body_store_mod.block_header_bytes + hdr.payload_len;
                        if (rem.len < need) break;

                        const pslice = rem[body_store_mod.block_header_bytes..need];
                        if (hdr.comp_len == 0) {
                            if (Crc32.hash(pslice) != hdr.expected_crc) return error.CorruptBackupBlob;
                        } else {
                            const rbuf = body_store_mod.BodyStore.decodeCanonicalBlock(a, hdr, pslice) catch |err| switch (err) {
                                error.OutOfMemory => return error.OutOfMemory,
                                else => return error.CorruptBackupBlob,
                            };
                            std.crypto.secureZero(u8, rbuf);
                            a.free(rbuf);
                        }
                        try valid_blocks.put(a, .{ .part_id = p.part_id, .block_offset = @intCast(blk_file_off) }, hdr.raw_len);
                        blk_file_off += need;
                        consumed += need;
                    }
                    if (consumed > 0) {
                        const leftover = carry.items.len - consumed;
                        if (leftover > 0) std.mem.copyForwards(u8, carry.items[0..leftover], carry.items[consumed..]);
                        carry.items.len = leftover;
                    }
                }
                if (carry.items.len != 0 or blk_file_off != p.total_bytes) return error.CorruptBackupBlob;
            }

            // Verify every live entity's `BodyRef` resolves to a validated `BRBODY02` block!
            var eit = decoded_st.entities.valueIterator();
            while (eit.next()) |ent| {
                if (!ent.alive) continue;
                const blk_raw_len = valid_blocks.get(.{
                    .part_id = ent.body_ref.part_id,
                    .block_offset = ent.body_ref.block_offset,
                }) orelse return error.CorruptBackupBlob;
                if (@as(u64, ent.body_ref.in_block_offset) + ent.body_ref.raw_len > blk_raw_len) {
                    return error.CorruptBackupBlob;
                }
            }
        }

        return .{
            .backup_id = m.backup_id,
            .backup_ts = m.backup_ts,
            .shards = @intCast(m.shards.len),
            .verified_blobs = verified_blobs.count(),
            .verified_bytes = total_bytes,
        };
    }
};

test "BackupRepo BRBCK001 incremental blob dedup, encrypted repo.key round-trip, and corruption rejection" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const base_path = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(base_path);
    const repo_path = try std.fmt.allocPrint(a, "{s}/repo-enc", .{base_path});
    defer a.free(repo_path);

    const kek: [32]u8 = @splat(0x7a);
    const bid1: [16]u8 = @splat(0x11);
    const domain: [16]u8 = @splat(0x96);

    const ShardState = @import("../shard/shard_state.zig").ShardState;
    const body_store_mod = @import("../shard/body_store.zig");
    const Crc32 = @import("wimble_kernel").storage.checksum.Crc32;
    var dummy_st = ShardState.init(a, 101);
    defer dummy_st.deinit();
    const raw_body = "canonical-body-chunk-alpha-secret-payload";
    const ek = try a.dupe(u8, "doc-1");
    try dummy_st.entities.put(a, ek, .{
        .alive = true,
        .incarnation = @splat(0x22),
        .revision = @splat(0x33),
        .ref_count = 0,
        .updated_hlc = 123456,
        .body_ref = .{
            .part_id = 1,
            .block_offset = 0,
            .in_block_offset = 0,
            .raw_len = raw_body.len,
        },
        .updated_index = 12,
    });
    dummy_st.live_count = 1;
    const fake_state = try dummy_st.encodeCheckpoint(a);
    defer a.free(fake_state);

    var chunk_a_buf: [body_store_mod.block_header_bytes + raw_body.len]u8 = @splat(0);
    @memcpy(chunk_a_buf[0..8], body_store_mod.block_magic);
    std.mem.writeInt(u32, chunk_a_buf[8..12], raw_body.len, .little);
    std.mem.writeInt(u32, chunk_a_buf[12..16], 0, .little);
    std.mem.writeInt(u32, chunk_a_buf[16..20], Crc32.hash(raw_body), .little);
    @memcpy(chunk_a_buf[body_store_mod.block_header_bytes..], raw_body);
    const chunk_a: []const u8 = &chunk_a_buf;

    var state_blob_id: [32]u8 = undefined;
    var chunk_blob_id: [32]u8 = undefined;
    {
        var repo = try BackupRepo.openOrInit(a, io, repo_path, kek);
        defer repo.deinit();

        const r_state = try repo.putBlobIfMissing(fake_state);
        try std.testing.expect(r_state.was_new);
        state_blob_id = r_state.blob_id;

        const r_c1 = try repo.putBlobIfMissing(chunk_a);
        try std.testing.expect(r_c1.was_new);
        chunk_blob_id = r_c1.blob_id;

        // Incremental 2nd put of identical chunk MUST deduplicate (`was_new == false`)!
        const r_c2 = try repo.putBlobIfMissing(chunk_a);
        try std.testing.expect(!r_c2.was_new);
        try std.testing.expectEqualSlices(u8, &chunk_blob_id, &r_c2.blob_id);

        var chunks = [_]ChunkRef{.{ .blob_id = chunk_blob_id, .raw_len = @intCast(chunk_a.len) }};
        var parts = [_]PartEntry{.{ .part_id = 1, .total_bytes = chunk_a.len, .chunks = &chunks }};
        var shards = [_]ShardEntry{.{
            .shard_id = 101,
            .kind = "article",
            .range_first = 0,
            .range_last = std.math.maxInt(u64),
            .applied_index = 12,
            .applied_term = 2,
            .live_count = 1,
            .tombstone_count = 0,
            .state_blob_id = state_blob_id,
            .state_raw_len = fake_state.len,
            .parts = &parts,
        }};
        try repo.writeManifest(.{
            .backup_id = bid1,
            .domain = domain,
            .backup_ts = 123456,
            .created_unix_ns = 999,
            .meta_epoch = 3,
            .schemas = &.{},
            .shards = &shards,
            .total_blobs = 2,
            .new_blobs = 2,
            .reused_blobs = 0,
            .total_bytes = fake_state.len + chunk_a.len,
            .new_bytes = fake_state.len + chunk_a.len,
        });
    }

    // Wrong or missing KEK fails closed!
    try std.testing.expectError(error.MissingEncryptionKey, BackupRepo.openExisting(a, io, repo_path, null));
    var bad_kek = kek;
    bad_kek[3] ^= 0xff;
    try std.testing.expectError(error.InvalidMasterKey, BackupRepo.openExisting(a, io, repo_path, bad_kek));

    // Correct KEK verifies cleanly, historical key rotation decrypts & authenticates,
    // duplicate `state_blob_id` across 2 shards fails closed, and 1-byte `.blob` tamper is rejected!
    {
        var repo = try BackupRepo.openExisting(a, io, repo_path, kek);
        defer repo.deinit();
        const rep = try repo.verifyBackup(a, domain, null);
        try std.testing.expectEqual(@as(u64, 2), rep.verified_blobs);

        // Key rotation: `primary` rotated to `key_id = 2`, original `key_id = 1` moved to `historical`
        const orig_key = repo.repo_ring.?.primary;
        var hist_arr = [1]at_rest_cipher.ActiveKey{orig_key};
        repo.repo_ring = .{
            .primary = .{ .algorithm = .xchacha20_poly1305, .key_id = 2, .dek = @splat(0xab) },
            .historical = &hist_arr,
        };
        const rot_plain = try repo.readAndVerifyBlobAlloc(a, chunk_blob_id, chunk_a.len);
        defer a.free(rot_plain);
        try std.testing.expectEqualSlices(u8, chunk_a, rot_plain);
        repo.repo_ring = .{ .primary = orig_key };

        // Duplicate `state_blob_id` across Shard 101 and Shard 102 MUST fail `verifyBackup`!
        const bid_dup: [16]u8 = @splat(0x22);
        var chunks_dup = [_]ChunkRef{.{ .blob_id = chunk_blob_id, .raw_len = @intCast(chunk_a.len) }};
        var parts_dup = [_]PartEntry{.{ .part_id = 1, .total_bytes = chunk_a.len, .chunks = &chunks_dup }};
        var shards_dup = [_]ShardEntry{
            .{
                .shard_id = 101,
                .kind = "article",
                .range_first = 0,
                .range_last = 1000,
                .applied_index = 12,
                .applied_term = 2,
                .live_count = 1,
                .tombstone_count = 0,
                .state_blob_id = state_blob_id,
                .state_raw_len = fake_state.len,
                .parts = &parts_dup,
            },
            .{
                .shard_id = 102,
                .kind = "article",
                .range_first = 1001,
                .range_last = std.math.maxInt(u64),
                .applied_index = 12,
                .applied_term = 2,
                .live_count = 1,
                .tombstone_count = 0,
                .state_blob_id = state_blob_id,
                .state_raw_len = fake_state.len,
                .parts = &parts_dup,
            },
        };
        try repo.writeManifest(.{
            .backup_id = bid_dup,
            .domain = domain,
            .backup_ts = 123456,
            .created_unix_ns = 1000,
            .meta_epoch = 3,
            .schemas = &.{},
            .shards = &shards_dup,
            .total_blobs = 2,
            .new_blobs = 0,
            .reused_blobs = 2,
            .total_bytes = fake_state.len * 2 + chunk_a.len * 2,
            .new_bytes = 0,
        });
        try std.testing.expectError(error.CorruptBackupBlob, repo.verifyBackup(a, domain, bid_dup));

        var hex_buf: [64]u8 = undefined;
        const hex = encodeHex(32, chunk_blob_id, &hex_buf);
        var rel_buf: [96]u8 = undefined;
        const rel = try std.fmt.bufPrint(&rel_buf, "{s}/{s}.blob", .{ hex[0..2], hex });
        const bf = try repo.blobs_dir.openFile(io, rel, .{ .mode = .read_write });
        var byte_Flip: [1]u8 = undefined;
        _ = try bf.readPositionalAll(io, &byte_Flip, 48);
        byte_Flip[0] ^= 0x01;
        try bf.writePositionalAll(io, &byte_Flip, 48);
        bf.close(io);

        try std.testing.expectError(error.CorruptBackupBlob, repo.verifyBackup(a, domain, bid1));
    }
}

test "ZS-316 BackupRepo.putBlobWithKnownId is thread-safe under parallel uploads" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const path = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(path);
    const repo_path = try std.fs.path.join(a, &.{ path, "parallel-repo" });
    defer a.free(repo_path);

    const kek: [32]u8 = @splat(0x5A);
    var repo = try BackupRepo.openOrInit(a, io, repo_path, kek);
    defer repo.deinit();

    const WorkerCtx = struct {
        repo: *BackupRepo,
        worker_id: usize,
        err: ?anyerror = null,

        fn run(ctx: *@This()) void {
            var buf: [256]u8 = undefined;
            for (0..12) |i| {
                // Deliberately include overlapping chunks across workers to exercise atomic rename + bucket_lock!
                const payload = std.fmt.bufPrint(&buf, "parallel-blob-shared-{d}-w-{d}", .{ i % 6, if (i < 6) 0 else ctx.worker_id }) catch unreachable;
                const bid = computeBlobId(ctx.repo.primaryKey(), payload);
                _ = ctx.repo.putBlobWithKnownId(bid, payload) catch |e| {
                    ctx.err = e;
                    return;
                };
            }
        }
    };

    var ctxs: [4]WorkerCtx = undefined;
    var threads: [4]std.Thread = undefined;
    for (0..4) |i| {
        ctxs[i] = .{ .repo = &repo, .worker_id = i + 1 };
        threads[i] = try std.Thread.spawn(.{}, WorkerCtx.run, .{&ctxs[i]});
    }
    for (threads) |th| th.join();
    for (ctxs) |c| if (c.err) |e| return e;

    try repo.syncDirtyBlobBuckets();
    var buf: [256]u8 = undefined;
    for (0..6) |i| {
        const payload = std.fmt.bufPrint(&buf, "parallel-blob-shared-{d}-w-0", .{i}) catch unreachable;
        const bid = computeBlobId(repo.primaryKey(), payload);
        const got = try repo.readAndVerifyBlobAlloc(a, bid, payload.len);
        defer a.free(got);
        try std.testing.expectEqualStrings(payload, got);
    }
}

test "ZS-318 BackupRepo.beginBlobStream streams plaintext and encrypted blobs across 64 KiB chunks and cleans up on mismatch" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const base = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(base);

    const plain_large = try a.alloc(u8, 160 * 1024 + 37);
    defer a.free(plain_large);
    for (plain_large, 0..) |*b, idx| b.* = @truncate(idx *% 43 + 11);

    const keks = [_]?[32]u8{ null, @splat(0x6b) };
    const names = [_][]const u8{ "stream-plain", "stream-enc" };
    for (keks, names) |kek, nm| {
        const rp = try std.fs.path.join(a, &.{ base, nm });
        defer a.free(rp);
        var repo = try BackupRepo.openOrInit(a, io, rp, kek);
        defer repo.deinit();

        const bid = computeBlobId(repo.primaryKey(), plain_large);
        {
            var s = try repo.beginBlobStream(bid, plain_large.len);
            defer s.deinit();
            var off: usize = 0;
            while (off < plain_large.len) {
                const take = @min(@as(usize, 19_111), plain_large.len - off);
                try s.write(plain_large[off .. off + take]);
                off += take;
            }
            const rc = try s.finish();
            try std.testing.expect(rc.was_new);
        }

        // Second stream of identical payload deduplicates (`was_new == false`) while still verifying digest.
        {
            var s2 = try repo.beginBlobStream(bid, plain_large.len);
            defer s2.deinit();
            try s2.write(plain_large);
            const rc2 = try s2.finish();
            try std.testing.expect(!rc2.was_new);
        }

        // Streaming read-back matches byte-for-byte.
        const got = try repo.readAndVerifyBlobAlloc(a, bid, plain_large.len);
        defer a.free(got);
        try std.testing.expectEqualSlices(u8, plain_large, got);

        // Digest mismatch fails closed in `finish()` and leaves zero `.blob` or `.tmp` behind!
        var bad_bid = bid;
        bad_bid[1] ^= 0xff;
        {
            var sb = try repo.beginBlobStream(bad_bid, plain_large.len);
            defer sb.deinit();
            try sb.write(plain_large);
            try std.testing.expectError(error.CorruptBackupBlob, sb.finish());
        }
        try std.testing.expect(!repo.hasBlob(bad_bid, plain_large.len));
        var hex_bad: [64]u8 = undefined;
        const bh = encodeHex(32, bad_bid, &hex_bad);
        var bdir = try repo.blobs_dir.openDir(io, bh[0..2], .{ .iterate = true });
        defer bdir.close(io);
        var bit = bdir.iterate();
        while (try bit.next(io)) |ent| {
            try std.testing.expect(!std.mem.endsWith(u8, ent.name, ".tmp"));
        }

        // Crafted overflowing `expected_raw_len` MUST fail closed without integer wrap/panic!
        if (kek != null) {
            try std.testing.expect(!repo.hasBlob(bid, std.math.maxInt(usize)));
            try std.testing.expectError(error.CorruptBackupBlob, repo.beginBlobStream(bid, std.math.maxInt(u64)));
        }
    }
}

test "ZS-331 BackupRepo.listManifests authenticates encrypted manifests and fails closed on missing KEK, tamper, or symlink" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const root_path = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(root_path);
    const repo_path = try std.fmt.allocPrint(a, "{s}/enc-repo", .{root_path});
    defer a.free(repo_path);

    const kek: [32]u8 = @splat(0x42);
    const bid1: [16]u8 = @splat(0x11);
    const bid2: [16]u8 = @splat(0x22);
    const dom: [16]u8 = @splat(0x99);
    {
        var repo = try BackupRepo.openOrInit(a, io, repo_path, kek);
        defer repo.deinit();
        var schemas = [_]SchemaEntry{.{ .kind = "article", .fingerprint = @splat(1), .schema_bytes = "s1", .revision = 1 }};
        var empty_shards = [_]ShardEntry{};
        try repo.writeManifest(.{
            .backup_id = bid1,
            .domain = dom,
            .backup_ts = 100,
            .created_unix_ns = 1000,
            .meta_epoch = 1,
            .schemas = &schemas,
            .shards = &empty_shards,
        });
        try repo.writeManifest(.{
            .backup_id = bid2,
            .parent_backup_id = bid1,
            .domain = dom,
            .backup_ts = 200,
            .created_unix_ns = 2000,
            .meta_epoch = 2,
            .schemas = &schemas,
            .shards = &empty_shards,
        });
    }

    // 1. Opening encrypted repo without KEK fails closed.
    try std.testing.expectError(error.MissingEncryptionKey, BackupRepo.openExisting(a, io, repo_path, null));

    // 2. Listing with KEK succeeds and orders newest-first.
    {
        var repo = try BackupRepo.openExisting(a, io, repo_path, kek);
        defer repo.deinit();
        const listed = try repo.listManifests(a);
        defer {
            for (listed) |*m| m.deinit(a);
            a.free(listed);
        }
        try std.testing.expectEqual(@as(usize, 2), listed.len);
        try std.testing.expect(listed[0].encrypted);
        try std.testing.expectEqualSlices(u8, &bid2, &listed[0].backup_id);
        try std.testing.expectEqualSlices(u8, &bid1, &listed[1].backup_id);
    }

    // 3. Symlink `.brbck` inside `manifests/` fails closed with `InvalidRepoPath`.
    {
        var repo = try BackupRepo.openExisting(a, io, repo_path, kek);
        defer repo.deinit();
        var sym_hex: [32]u8 = undefined;
        _ = encodeHex(16, @as([16]u8, @splat(0x33)), &sym_hex);
        const sym_name = try std.fmt.allocPrint(a, "{s}.brbck", .{sym_hex});
        defer a.free(sym_name);
        try repo.manifests_dir.symLink(io, "/etc/hosts", sym_name, .{});
        try std.testing.expectError(error.InvalidRepoPath, repo.listManifests(a));
        try repo.manifests_dir.deleteFile(io, sym_name);
    }

    // 4. Tampered manifest fails closed with `CorruptBackupManifest`.
    {
        var repo = try BackupRepo.openExisting(a, io, repo_path, kek);
        defer repo.deinit();
        var hex1: [32]u8 = undefined;
        _ = encodeHex(16, bid1, &hex1);
        const name1 = try std.fmt.allocPrint(a, "{s}.brbck", .{hex1});
        defer a.free(name1);
        const f = try repo.manifests_dir.openFile(io, name1, .{ .mode = .read_write });
        defer f.close(io);
        var byte: [1]u8 = undefined;
        _ = try f.readPositionalAll(io, &byte, 20);
        byte[0] ^= 0xff;
        try f.writePositionalAll(io, &byte, 20);
        try std.testing.expectError(error.CorruptBackupManifest, repo.listManifests(a));
    }
}

test "ZS-367 BackupRepo fail-closed on plaintext repo with KEK, repo.key deletion downgrade, and 2 GiB verifyBackupFull bomb" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const ShardState = @import("../shard/shard_state.zig").ShardState;
    const body_store_mod = @import("../shard/body_store.zig");

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [std.fs.max_path_bytes]u8 = undefined;
    const repo_path = pbuf[0..try tmp.dir.realPath(io, &pbuf)];
    const domain: [16]u8 = @splat(0x67);
    const kek: [32]u8 = @splat(0x9a);

    // 1. Seed a valid plaintext repository with one backup manifest and blob.
    const bid_plain: [16]u8 = @splat(0x11);
    {
        var repo = try BackupRepo.openOrInit(a, io, repo_path, null);
        defer repo.deinit();
        var st = ShardState.init(a, 101);
        defer st.deinit();
        const sb = try st.encodeCheckpoint(a);
        defer a.free(sb);
        const put_s = try repo.putBlobIfMissing(sb);
        var shards = [_]ShardEntry{.{
            .shard_id = 101,
            .kind = "doc",
            .range_first = 0,
            .range_last = std.math.maxInt(u64),
            .applied_index = 1,
            .applied_term = 1,
            .live_count = 0,
            .tombstone_count = 0,
            .state_blob_id = put_s.blob_id,
            .state_raw_len = sb.len,
            .parts = &.{},
        }};
        try repo.writeManifest(.{
            .backup_id = bid_plain,
            .domain = domain,
            .backup_ts = 10,
            .created_unix_ns = 10,
            .meta_epoch = 1,
            .total_blobs = 1,
            .total_bytes = sb.len,
            .new_bytes = sb.len,
            .schemas = &.{},
            .shards = &shards,
        });
    }

    // 2. Opening existing plaintext repo with `kek != null` (both `openOrInitWithCipher` and `openExisting`)
    //    MUST fail closed with `PlaintextFileInEncryptedStore` and NEVER create `repo.key`!
    try std.testing.expectError(error.PlaintextFileInEncryptedStore, BackupRepo.openOrInit(a, io, repo_path, kek));
    try std.testing.expectError(error.FileNotFound, tmp.dir.access(io, "repo.key", .{}));
    try std.testing.expectError(error.PlaintextFileInEncryptedStore, BackupRepo.openExisting(a, io, repo_path, kek));

    // Existing plaintext backup remains intact and verifiable when opened without KEK.
    {
        var repo = try BackupRepo.openExisting(a, io, repo_path, null);
        defer repo.deinit();
        const rep = try repo.verifyBackup(a, domain, bid_plain);
        try std.testing.expectEqualSlices(u8, &bid_plain, &rep.backup_id);
    }

    // 3. `verifyBackupFull` rejects a 2 GiB `raw_len` bomb block deterministically with zero giant alloc!
    {
        var repo = try BackupRepo.openOrInit(a, io, repo_path, null);
        defer repo.deinit();
        var st = ShardState.init(a, 101);
        defer st.deinit();
        const sb = try st.encodeCheckpoint(a);
        defer a.free(sb);
        const put_s = try repo.putBlobIfMissing(sb);

        // Craft a tiny 80-byte `BRBODY02` block claiming `raw_len = 2 GiB - 1` (`comp_len = 16`).
        var bomb_blk: [body_store_mod.block_header_bytes + 16]u8 = @splat(0);
        @memcpy(bomb_blk[0..8], body_store_mod.block_magic);
        std.mem.writeInt(u32, bomb_blk[8..12], std.math.maxInt(u32) / 2, .little);
        std.mem.writeInt(u32, bomb_blk[12..16], 16, .little);
        const put_b = try repo.putBlobIfMissing(&bomb_blk);

        var chunks = [_]ChunkRef{.{ .blob_id = put_b.blob_id, .raw_len = bomb_blk.len }};
        var parts = [_]PartEntry{.{ .part_id = 1, .total_bytes = bomb_blk.len, .chunks = &chunks }};
        var shards = [_]ShardEntry{.{
            .shard_id = 101,
            .kind = "doc",
            .range_first = 0,
            .range_last = std.math.maxInt(u64),
            .applied_index = 1,
            .applied_term = 1,
            .live_count = 0,
            .tombstone_count = 0,
            .state_blob_id = put_s.blob_id,
            .state_raw_len = sb.len,
            .parts = &parts,
        }};
        const bid_bomb: [16]u8 = @splat(0x22);
        try repo.writeManifest(.{
            .backup_id = bid_bomb,
            .domain = domain,
            .backup_ts = 20,
            .created_unix_ns = 20,
            .meta_epoch = 1,
            .total_blobs = 2,
            .total_bytes = sb.len + bomb_blk.len,
            .new_bytes = bomb_blk.len,
            .schemas = &.{},
            .shards = &shards,
        });
        try std.testing.expectError(error.CorruptBackupBlob, repo.verifyBackup(a, domain, bid_bomb));
    }
}

test "ZS-355 BackupRepo BlobReader streams multi-chunk BRSHARD4 state in plaintext and encrypted repos" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const ShardState = @import("../shard/shard_state.zig").ShardState;

    const keks = [_]?[32]u8{ null, @splat(0x5b) };
    const domain: [16]u8 = @splat(0x44);

    for (keks, 0..) |kek_opt, ki| {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        const repo_path = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}", .{&tmp.sub_path});
        defer a.free(repo_path);

        var repo = try BackupRepo.openOrInit(a, io, repo_path, kek_opt);
        defer repo.deinit();

        var st = ShardState.init(a, 505);
        defer st.deinit();
        st.applied_index = 9;
        st.applied_term = 2;
        st.last_hlc = 9000;

        // Populate 80 idempotency records so 256-byte chunk target creates >20 independent BRSHARD4 chunks!
        for (0..80) |i| {
            var rbuf: [32]u8 = undefined;
            const rk = try a.dupe(u8, std.fmt.bufPrint(&rbuf, "idem-stream-{d:0>4}", .{i}) catch unreachable);
            errdefer a.free(rk);
            try st.idempotency.put(a, rk, .{
                .request_digest = @splat(@as(u8, @truncate(i + 1))),
                .tag = .applied,
                .incarnation = @splat(0x11),
                .revision = @splat(0x22),
                .hlc_ts = 1000 + i,
                .shard_index = 1 + i,
            });
            try st.idempotency_order.append(a, rk);
        }

        const sb = try st.encodeCheckpointOpts(a, .{ .chunk_target_bytes = 256 });
        defer a.free(sb);

        const put_s = try repo.putBlobIfMissing(sb);
        try std.testing.expect(repo.hasBlob(put_s.blob_id, sb.len));

        // Verify streaming `BlobReader` reads exact bytes + passes `finish()`!
        {
            var rdr = try repo.openBlobReader(a, put_s.blob_id, sb.len);
            defer rdr.deinit();
            var decoded = try ShardState.readCheckpointStream(a, &rdr);
            defer decoded.deinit();
            try rdr.finish();
            try std.testing.expectEqual(@as(u64, 505), decoded.shard_id);
            try std.testing.expectEqual(@as(u64, 9), decoded.applied_index);
            try std.testing.expectEqual(@as(usize, 80), decoded.idempotency.count());
        }

        // Verify full manifest backup verification uses streaming `BlobReader`.
        var shards = [_]ShardEntry{.{
            .shard_id = 505,
            .kind = "item",
            .range_first = 0,
            .range_last = std.math.maxInt(u64),
            .applied_index = 9,
            .applied_term = 2,
            .live_count = 0,
            .tombstone_count = 0,
            .state_blob_id = put_s.blob_id,
            .state_raw_len = sb.len,
            .parts = &.{},
        }};
        const bid: [16]u8 = @splat(@as(u8, @intCast(0x80 + ki)));
        try repo.writeManifest(.{
            .backup_id = bid,
            .domain = domain,
            .backup_ts = 9000,
            .created_unix_ns = 9000,
            .meta_epoch = 1,
            .total_blobs = 1,
            .total_bytes = sb.len,
            .new_bytes = sb.len,
            .schemas = &.{},
            .shards = &shards,
        });
        // Verify OOM at every allocation point inside readManifest / readAndVerifyBlobAlloc
        // (including inside decryptZseatAlloc / decryptZseatDeterministicBlobFromFileAlloc)
        // propagates `error.OutOfMemory` rather than `CorruptBackupManifest` / `CorruptBackupBlob` (`ZS-480`).
        for (0..6) |fi| {
            var fm = std.testing.FailingAllocator.init(a, .{ .fail_index = fi });
            if (repo.readManifest(fm.allocator(), bid)) |m_val| {
                var m_ok = m_val;
                m_ok.deinit(fm.allocator());
                break;
            } else |err| {
                try std.testing.expectEqual(error.OutOfMemory, err);
            }
        }
        for (0..6) |fi| {
            var fb = std.testing.FailingAllocator.init(a, .{ .fail_index = fi });
            if (repo.readAndVerifyBlobAlloc(fb.allocator(), put_s.blob_id, sb.len)) |b_ok| {
                fb.allocator().free(b_ok);
                break;
            } else |err| {
                try std.testing.expectEqual(error.OutOfMemory, err);
            }
        }
        const rep = try repo.verifyBackup(a, domain, bid);
        try std.testing.expectEqualSlices(u8, &bid, &rep.backup_id);
    }
}
