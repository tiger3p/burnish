//! Confined Read-Only Static SPA File Server for `--console-dir` (`ZS-332`).
//!
//! Security & Boundary Invariants (`DESIGN-PLATFORM §6`, `AGENTS.md §1`):
//! - Strictly imports ONLY `std` and local `http_parse.zig` (zero Core/product imports).
//! - Rejects `..`, `.`, `\`, NUL/control bytes, percent-encoded dot/slash/backslash
//!   traversal, intermediate symlink escapes (canonical `realPath` prefix check),
//!   and direct leaf symlinks (`O_NOFOLLOW` + regular-file `stat` check).
//! - Caps single served files at `16 MiB` and serves `index.html` ONLY for
//!   extensionless SPA client-side routes (missing `.js`/`.css`/etc. return `404`).
const std = @import("std");
const builtin = @import("builtin");
const A = std.mem.Allocator;
const http_parse = @import("http_parse.zig");

pub const max_static_file_bytes: usize = 16 * 1024 * 1024;
pub const max_rel_path_bytes: usize = 1024;

pub const html_security_headers: []const u8 =
    "Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; img-src 'self' data:; font-src 'self' data:; base-uri 'self'; form-action 'self'; frame-ancestors 'none'\r\n" ++
    "X-Content-Type-Options: nosniff\r\n" ++
    "X-Frame-Options: DENY\r\n" ++
    "Referrer-Policy: no-referrer\r\n" ++
    "Cache-Control: no-store\r\n";

pub const asset_immutable_headers: []const u8 =
    "X-Content-Type-Options: nosniff\r\n" ++
    "Cache-Control: public, max-age=31536000, immutable\r\n";

pub const asset_default_headers: []const u8 =
    "X-Content-Type-Options: nosniff\r\n" ++
    "Cache-Control: public, max-age=300\r\n";

pub const ServeError = error{
    InvalidPath,
    NotFound,
    FileTooLarge,
    OutOfMemory,
};

pub const ServedFile = struct {
    content_type: []const u8,
    extra_headers: []const u8,
    body: []u8,
    compressible: bool,
};

fn containsForbiddenRawToken(raw: []const u8) bool {
    if (raw.len == 0 or raw[0] != '/') return true;
    for (raw) |c| {
        if (c < 0x20 or c == 0x7f or c == '\\') return true;
    }
    var i: usize = 0;
    while (i < raw.len) : (i += 1) {
        if (raw[i] == '%' and i + 2 < raw.len) {
            const h1 = std.ascii.toLower(raw[i + 1]);
            const h2 = std.ascii.toLower(raw[i + 2]);
            // Block encoded NUL (%00), slash (%2f), backslash (%5c), and dot (%2e).
            if ((h1 == '0' and h2 == '0') or
                (h1 == '2' and (h2 == 'e' or h2 == 'f')) or
                (h1 == '5' and h2 == 'c'))
            {
                return true;
            }
        }
    }
    return false;
}

/// Sanitize and normalize a URL path (e.g. `"/assets/app.js"` -> `"assets/app.js"`,
/// `"/"` -> `""`). Rejects any traversal, dot-segment, NUL/control byte, or non-UTF-8.
pub fn sanitizeRelPath(a: A, raw_url_path: []const u8) error{ InvalidPath, OutOfMemory }![]u8 {
    if (containsForbiddenRawToken(raw_url_path)) return error.InvalidPath;
    const decoded = http_parse.percentDecode(a, raw_url_path) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidPath,
    };
    defer a.free(decoded);

    if (decoded.len == 0 or decoded[0] != '/' or decoded.len > max_rel_path_bytes) return error.InvalidPath;
    if (!std.unicode.utf8ValidateSlice(decoded)) return error.InvalidPath;
    for (decoded) |c| {
        if (c < 0x20 or c == 0x7f or c == '\\') return error.InvalidPath;
    }

    const trimmed = std.mem.trim(u8, decoded, "/");
    if (trimmed.len == 0) return a.alloc(u8, 0);

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    var it = std.mem.splitScalar(u8, trimmed, '/');
    var first = true;
    while (it.next()) |seg| {
        if (seg.len == 0 or std.mem.eql(u8, seg, ".") or std.mem.eql(u8, seg, "..")) {
            return error.InvalidPath;
        }
        if (!first) try out.append(a, '/');
        try out.appendSlice(a, seg);
        first = false;
    }
    return out.toOwnedSlice(a);
}

fn hasFileExtension(rel_path: []const u8) bool {
    const base = if (std.mem.lastIndexOfScalar(u8, rel_path, '/')) |s| rel_path[s + 1 ..] else rel_path;
    const dot = std.mem.lastIndexOfScalar(u8, base, '.') orelse return false;
    return dot > 0 and dot + 1 < base.len;
}

pub fn contentTypeForPath(path: []const u8) struct { mime: []const u8, compressible: bool } {
    if (std.ascii.endsWithIgnoreCase(path, ".html") or std.ascii.endsWithIgnoreCase(path, ".htm"))
        return .{ .mime = "text/html; charset=utf-8", .compressible = true };
    if (std.ascii.endsWithIgnoreCase(path, ".js") or std.ascii.endsWithIgnoreCase(path, ".mjs"))
        return .{ .mime = "application/javascript; charset=utf-8", .compressible = true };
    if (std.ascii.endsWithIgnoreCase(path, ".css"))
        return .{ .mime = "text/css; charset=utf-8", .compressible = true };
    if (std.ascii.endsWithIgnoreCase(path, ".svg"))
        return .{ .mime = "image/svg+xml", .compressible = true };
    if (std.ascii.endsWithIgnoreCase(path, ".json") or std.ascii.endsWithIgnoreCase(path, ".map"))
        return .{ .mime = "application/json; charset=utf-8", .compressible = true };
    if (std.ascii.endsWithIgnoreCase(path, ".txt"))
        return .{ .mime = "text/plain; charset=utf-8", .compressible = true };
    if (std.ascii.endsWithIgnoreCase(path, ".png"))
        return .{ .mime = "image/png", .compressible = false };
    if (std.ascii.endsWithIgnoreCase(path, ".jpg") or std.ascii.endsWithIgnoreCase(path, ".jpeg"))
        return .{ .mime = "image/jpeg", .compressible = false };
    if (std.ascii.endsWithIgnoreCase(path, ".webp"))
        return .{ .mime = "image/webp", .compressible = false };
    if (std.ascii.endsWithIgnoreCase(path, ".ico"))
        return .{ .mime = "image/x-icon", .compressible = false };
    if (std.ascii.endsWithIgnoreCase(path, ".woff2"))
        return .{ .mime = "font/woff2", .compressible = false };
    if (std.ascii.endsWithIgnoreCase(path, ".woff"))
        return .{ .mime = "font/woff", .compressible = false };
    return .{ .mime = "application/octet-stream", .compressible = false };
}

fn openNoFollowRegular(io: std.Io, dir: std.Io.Dir, rel_path: []const u8) !std.Io.File {
    if (rel_path.len == 0 or rel_path.len >= std.fs.max_path_bytes) return error.InvalidPath;
    if (builtin.os.tag != .windows) {
        var zbuf: [std.fs.max_path_bytes]u8 = undefined;
        @memcpy(zbuf[0..rel_path.len], rel_path);
        zbuf[rel_path.len] = 0;
        const path_z: [:0]const u8 = zbuf[0..rel_path.len :0];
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
            if (err == .NOENT or err == .NOTDIR) return error.NotFound;
            if (err == .LOOP or err == .ISDIR or err == .ACCES or err == .PERM) return error.InvalidPath;
            return error.NotFound;
        }
        const f = std.Io.File{ .handle = fd, .flags = .{ .nonblocking = true } };
        errdefer f.close(io);
        const st = f.stat(io) catch return error.NotFound;
        if (st.kind != .file) return error.NotFound;
        return f;
    } else {
        const st = dir.statFile(io, rel_path, .{ .follow_symlinks = false }) catch return error.NotFound;
        if (st.kind != .file) return error.NotFound;
        return dir.openFile(io, rel_path, .{ .mode = .read_only }) catch return error.NotFound;
    }
}

pub const StaticConsoleDir = struct {
    allocator: A,
    io: std.Io,
    root_dir: std.Io.Dir,
    root_real_path: [:0]u8,

    pub fn open(a: A, io: std.Io, dir_path: []const u8) !StaticConsoleDir {
        if (dir_path.len == 0 or std.mem.indexOfScalar(u8, dir_path, 0) != null) return error.InvalidConsoleDir;
        var root_dir = std.Io.Dir.cwd().openDir(io, dir_path, .{}) catch return error.InvalidConsoleDir;
        errdefer root_dir.close(io);

        const real_path = root_dir.realPathFileAlloc(io, ".", a) catch return error.InvalidConsoleDir;
        errdefer a.free(real_path);
        if (real_path.len <= 1) return error.InvalidConsoleDir; // Refuse filesystem root `/`.

        // Require `index.html` to exist as a confined regular file at startup so misconfigured `--console-dir` fails fast!
        const idx_real = root_dir.realPathFileAlloc(io, "index.html", a) catch return error.MissingConsoleIndex;
        defer a.free(idx_real);
        if (!isStrictlyInsideRoot(real_path, idx_real)) return error.InvalidConsoleDir;
        const idx_f = openNoFollowRegular(io, root_dir, "index.html") catch return error.MissingConsoleIndex;
        idx_f.close(io);

        return .{
            .allocator = a,
            .io = io,
            .root_dir = root_dir,
            .root_real_path = real_path,
        };
    }

    pub fn deinit(self: *StaticConsoleDir) void {
        self.root_dir.close(self.io);
        self.allocator.free(self.root_real_path);
        self.* = undefined;
    }

    fn isStrictlyInsideRoot(root_real: []const u8, candidate_real: []const u8) bool {
        if (candidate_real.len <= root_real.len + 1) return false;
        if (!std.mem.startsWith(u8, candidate_real, root_real)) return false;
        return candidate_real[root_real.len] == '/';
    }

    fn readConfinedFile(self: *const StaticConsoleDir, a: A, rel_path: []const u8) ServeError![]u8 {
        const resolved = self.root_dir.realPathFileAlloc(self.io, rel_path, a) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.NotFound,
        };
        defer a.free(resolved);
        if (!isStrictlyInsideRoot(self.root_real_path, resolved)) return error.InvalidPath;

        const f = openNoFollowRegular(self.io, self.root_dir, rel_path) catch |err| switch (err) {
            error.InvalidPath => return error.InvalidPath,
            else => return error.NotFound,
        };
        defer f.close(self.io);

        const st = f.stat(self.io) catch return error.NotFound;
        if (st.size > max_static_file_bytes) return error.FileTooLarge;
        const len: usize = @intCast(st.size);
        const buf = try a.alloc(u8, len);
        errdefer a.free(buf);
        if (len > 0) {
            const got = f.readPositionalAll(self.io, buf, 0) catch return error.NotFound;
            if (got != len) return error.NotFound;
        }
        return buf;
    }

    /// Resolve `raw_url_path` to a confined file (or `index.html` for extensionless SPA routes).
    pub fn serve(self: *const StaticConsoleDir, a: A, raw_url_path: []const u8) ServeError!ServedFile {
        const rel = try sanitizeRelPath(a, raw_url_path);
        defer a.free(rel);

        if (rel.len == 0) {
            const body = try self.readConfinedFile(a, "index.html");
            return .{
                .content_type = "text/html; charset=utf-8",
                .extra_headers = html_security_headers,
                .body = body,
                .compressible = true,
            };
        }

        if (self.readConfinedFile(a, rel)) |body| {
            const ct = contentTypeForPath(rel);
            const hdrs = if (std.ascii.endsWithIgnoreCase(rel, ".html") or std.ascii.endsWithIgnoreCase(rel, ".htm"))
                html_security_headers
            else if (std.ascii.startsWithIgnoreCase(rel, "assets/"))
                asset_immutable_headers
            else
                asset_default_headers;
            return .{
                .content_type = ct.mime,
                .extra_headers = hdrs,
                .body = body,
                .compressible = ct.compressible,
            };
        } else |err| switch (err) {
            error.NotFound => {
                // Extensionless client-side routes (e.g. `/cluster`, `/collections/article`) fall back to SPA `index.html`.
                if (!hasFileExtension(rel)) {
                    const body = try self.readConfinedFile(a, "index.html");
                    return .{
                        .content_type = "text/html; charset=utf-8",
                        .extra_headers = html_security_headers,
                        .body = body,
                        .compressible = true,
                    };
                }
                return error.NotFound;
            },
            else => return err,
        }
    }
};

test "ZS-332 StaticConsoleDir serves assets, SPA fallback, and blocks traversal & symlink escapes" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.createDirPath(io, "console/assets");
    {
        const f = try tmp.dir.createFile(io, "console/index.html", .{});
        defer f.close(io);
        try f.writePositionalAll(io, "<!doctype html><div id=\"root\"></div>", 0);
    }
    {
        const f = try tmp.dir.createFile(io, "console/assets/app.js", .{});
        defer f.close(io);
        try f.writePositionalAll(io, "console.log('ok');", 0);
    }
    {
        const f = try tmp.dir.createFile(io, "secret.txt", .{});
        defer f.close(io);
        try f.writePositionalAll(io, "TOP_SECRET", 0);
    }
    const root_abs = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(root_abs);
    const console_abs = try std.fmt.allocPrint(a, "{s}/console", .{root_abs});
    defer a.free(console_abs);
    const secret_abs = try std.fmt.allocPrint(a, "{s}/secret.txt", .{root_abs});
    defer a.free(secret_abs);

    // Symlink inside console dir pointing outside MUST be rejected!
    try tmp.dir.symLink(io, secret_abs, "console/escape.txt", .{});

    var srv = try StaticConsoleDir.open(a, io, console_abs);
    defer srv.deinit();

    // 1. Root serves index.html with CSP & no-store.
    {
        const s = try srv.serve(a, "/");
        defer a.free(s.body);
        try std.testing.expectEqualStrings("text/html; charset=utf-8", s.content_type);
        try std.testing.expect(std.mem.indexOf(u8, s.extra_headers, "no-store") != null);
        try std.testing.expectEqualStrings("<!doctype html><div id=\"root\"></div>", s.body);
    }
    // 2. Asset serves exact MIME + immutable cache.
    {
        const s = try srv.serve(a, "/assets/app.js");
        defer a.free(s.body);
        try std.testing.expectEqualStrings("application/javascript; charset=utf-8", s.content_type);
        try std.testing.expect(std.mem.indexOf(u8, s.extra_headers, "immutable") != null);
        try std.testing.expectEqualStrings("console.log('ok');", s.body);
    }
    // 3. Extensionless SPA route falls back to index.html.
    {
        const s = try srv.serve(a, "/collections");
        defer a.free(s.body);
        try std.testing.expectEqualStrings("text/html; charset=utf-8", s.content_type);
        try std.testing.expectEqualStrings("<!doctype html><div id=\"root\"></div>", s.body);
    }
    // 4. Missing static asset returns NotFound (NOT index.html).
    try std.testing.expectError(error.NotFound, srv.serve(a, "/assets/missing.js"));

    // 5. Path traversal and symlink escape attacks are rejected fail-closed!
    try std.testing.expectError(error.InvalidPath, srv.serve(a, "/../secret.txt"));
    try std.testing.expectError(error.InvalidPath, srv.serve(a, "/%2e%2e/secret.txt"));
    try std.testing.expectError(error.InvalidPath, srv.serve(a, "/%2E%2E%2Fsecret.txt"));
    try std.testing.expectError(error.InvalidPath, srv.serve(a, "/assets/..\\secret.txt"));
    try std.testing.expectError(error.InvalidPath, srv.serve(a, "/escape.txt"));
}
