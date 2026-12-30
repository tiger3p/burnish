//! Zero-config single-command launcher (`burnish up [dir]`, `ZS-496`).
//!
//! Bootstraps a self-contained Burnish directory (`data/`, private `0o600`
//! ECDSA P-256 TLS credentials in `tls/`, infrastructure `burnish.yaml`, and a
//! ready-to-use native SDK `client.json`), auto-discovers bundled Admin Console
//! static assets (`../share/burnish/console`) and external tokenizer plugins
//! (`../lib/burnish/plugins/libburnish_*`), and delegates directly to `serve`
//! (`Replace, Never Sidecar`).
const std = @import("std");
const builtin = @import("builtin");
const A = std.mem.Allocator;
const Io = std.Io;
const Provider = @import("wimble_kernel").analysis.analyzer.Provider;
const cert_gen = @import("../net/cert_gen.zig");
const serve = @import("serve.zig");
const yaml_config = @import("yaml_config.zig");
const client_config = @import("client_config.zig");
const sdk = @import("../client.zig");

pub const Options = struct {
    home_dir: ?[]const u8 = null,
    bind: ?[]const u8 = null,
    http_port: ?u16 = null,
    no_http: bool = false,
    native_port: ?u16 = null,
    peer_port: ?u16 = null,
    metrics_port: ?u16 = null,
    auth_mode: enum { auto, enabled, disabled } = .auto,
    memory_limit: ?[]const u8 = null,
    disk_limit: ?[]const u8 = null,
    cpu_workers: ?usize = null,
    console_dir: ?[]const u8 = null,
    no_console: bool = false,
    no_plugins: bool = false,
    prepare_only: bool = false,
    exe_path_override: ?[]const u8 = null,

    pub fn disablesConsole(self: Options) bool {
        if (self.no_console) return true;
        if (self.console_dir) |cd| {
            return std.ascii.eqlIgnoreCase(cd, "none") or std.ascii.eqlIgnoreCase(cd, "off");
        }
        return false;
    }

    pub fn hasCustomConsoleDir(self: Options) bool {
        return self.console_dir != null and !self.disablesConsole();
    }
};

pub const PreparedHome = struct {
    home_abs: [:0]u8,
    config_abs: []u8,
    client_json_abs: []u8,
    ca_abs: []u8,
    console_dir: ?[]u8,
    plugin_count: usize,
    created_config: bool,
    created_tls: bool,
    security_enabled: bool,
    native_host: []u8,
    http_host: []u8,
    http_port: ?u16,
    native_port: u16,

    pub fn deinit(self: *PreparedHome, a: A) void {
        a.free(self.home_abs);
        a.free(self.config_abs);
        a.free(self.client_json_abs);
        a.free(self.ca_abs);
        if (self.console_dir) |cd| a.free(cd);
        a.free(self.native_host);
        a.free(self.http_host);
        self.* = undefined;
    }
};

pub fn parseOptions(args: []const []const u8) !Options {
    var opts = Options{};
    var ai: usize = 0;
    while (ai < args.len) : (ai += 1) {
        const arg = args[ai];
        if (std.mem.eql(u8, arg, "--data-dir") or std.mem.eql(u8, arg, "--dir")) {
            if (ai + 1 >= args.len or opts.home_dir != null) return error.Usage;
            ai += 1;
            if (args[ai].len == 0) return error.Usage;
            opts.home_dir = args[ai];
        } else if (std.mem.eql(u8, arg, "--bind")) {
            if (ai + 1 >= args.len) return error.Usage;
            ai += 1;
            if (args[ai].len == 0) return error.Usage;
            opts.bind = args[ai];
        } else if (std.mem.eql(u8, arg, "--http-port")) {
            if (ai + 1 >= args.len) return error.Usage;
            ai += 1;
            const p = std.fmt.parseInt(u16, args[ai], 10) catch return error.Usage;
            if (p == 0) return error.Usage;
            opts.http_port = p;
        } else if (std.mem.eql(u8, arg, "--no-http")) {
            opts.no_http = true;
        } else if (std.mem.eql(u8, arg, "--native-port")) {
            if (ai + 1 >= args.len) return error.Usage;
            ai += 1;
            const p = std.fmt.parseInt(u16, args[ai], 10) catch return error.Usage;
            if (p == 0) return error.Usage;
            opts.native_port = p;
        } else if (std.mem.eql(u8, arg, "--peer-port")) {
            if (ai + 1 >= args.len) return error.Usage;
            ai += 1;
            const p = std.fmt.parseInt(u16, args[ai], 10) catch return error.Usage;
            if (p == 0) return error.Usage;
            opts.peer_port = p;
        } else if (std.mem.eql(u8, arg, "--metrics-port")) {
            if (ai + 1 >= args.len) return error.Usage;
            ai += 1;
            const p = std.fmt.parseInt(u16, args[ai], 10) catch return error.Usage;
            if (p == 0) return error.Usage;
            opts.metrics_port = p;
        } else if (std.mem.eql(u8, arg, "--auth")) {
            if (opts.auth_mode == .disabled) return error.Usage;
            opts.auth_mode = .enabled;
        } else if (std.mem.eql(u8, arg, "--no-auth")) {
            if (opts.auth_mode == .enabled) return error.Usage;
            opts.auth_mode = .disabled;
        } else if (std.mem.eql(u8, arg, "--memory-limit")) {
            if (ai + 1 >= args.len) return error.Usage;
            ai += 1;
            opts.memory_limit = args[ai];
        } else if (std.mem.eql(u8, arg, "--disk-limit")) {
            if (ai + 1 >= args.len) return error.Usage;
            ai += 1;
            opts.disk_limit = args[ai];
        } else if (std.mem.eql(u8, arg, "--cpu-workers")) {
            if (ai + 1 >= args.len) return error.Usage;
            ai += 1;
            const w = std.fmt.parseInt(usize, args[ai], 10) catch return error.Usage;
            if (w == 0) return error.Usage;
            opts.cpu_workers = w;
        } else if (std.mem.eql(u8, arg, "--console-dir")) {
            if (ai + 1 >= args.len) return error.Usage;
            ai += 1;
            opts.console_dir = args[ai];
        } else if (std.mem.eql(u8, arg, "--no-console")) {
            opts.no_console = true;
        } else if (std.mem.eql(u8, arg, "--no-plugins")) {
            opts.no_plugins = true;
        } else if (std.mem.eql(u8, arg, "--prepare-only")) {
            opts.prepare_only = true;
        } else if (!std.mem.startsWith(u8, arg, "-") and opts.home_dir == null) {
            if (arg.len == 0) return error.Usage;
            opts.home_dir = arg;
        } else {
            return error.Usage;
        }
    }
    if (opts.no_http and opts.http_port != null) return error.Usage;
    if (opts.no_console and opts.console_dir != null) return error.Usage;
    return opts;
}

fn formatHostPort(buf: []u8, host: []const u8, port: u16) ![]const u8 {
    if (std.mem.indexOfScalar(u8, host, ':') != null and !std.mem.startsWith(u8, host, "[")) {
        return std.fmt.bufPrint(buf, "[{s}]:{d}", .{ host, port });
    }
    return std.fmt.bufPrint(buf, "{s}:{d}", .{ host, port });
}

fn connectHostForBind(bind_ip: []const u8) []const u8 {
    if (std.mem.eql(u8, bind_ip, "0.0.0.0")) return "127.0.0.1";
    if (std.mem.eql(u8, bind_ip, "::")) return "::1";
    return bind_ip;
}

fn ipAddressHostAlloc(a: A, addr: Io.net.IpAddress) ![]u8 {
    var buf: [128]u8 = undefined;
    const formatted = try std.fmt.bufPrint(&buf, "{f}", .{addr});
    const hp = try sdk.parseHostPort(formatted);
    return a.dupe(u8, hp.host);
}

fn fileExists(io: Io, dir: Io.Dir, sub_path: []const u8) bool {
    const f = dir.openFile(io, sub_path, .{}) catch return false;
    f.close(io);
    return true;
}

fn atomicWriteFileMode(io: Io, dir: Io.Dir, sub_path: []const u8, data: []const u8, mode: std.posix.mode_t) !void {
    var tmp_buf: [256]u8 = undefined;
    const tmp_name = try std.fmt.bufPrint(&tmp_buf, ".{s}.tmp", .{sub_path});
    const perms: Io.File.Permissions = if (comptime builtin.os.tag != .windows) .fromMode(mode) else .default_file;
    const f = try dir.createFile(io, tmp_name, .{ .truncate = true, .permissions = perms });
    errdefer dir.deleteFile(io, tmp_name) catch {};
    {
        defer f.close(io);
        if (comptime builtin.os.tag != .windows) {
            try f.setPermissions(io, .fromMode(mode));
        }
        try f.writeStreamingAll(io, data);
        try f.sync(io);
    }
    try dir.rename(tmp_name, dir, sub_path, io);
}

fn appendYamlQuoted(out: *std.ArrayList(u8), a: A, s: []const u8) !void {
    for (s) |ch| {
        if (ch < 0x20 or ch == 0x7f) return error.InvalidConfiguration;
    }
    try out.append(a, '"');
    for (s) |ch| {
        switch (ch) {
            '\\' => try out.appendSlice(a, "\\\\"),
            '"' => try out.appendSlice(a, "\\\""),
            else => try out.append(a, ch),
        }
    }
    try out.append(a, '"');
}

fn discoverConsoleDir(a: A, io: Io, exe_path: []const u8, env: yaml_config.EnvLookup, opts: Options) !?[:0]u8 {
    if (opts.no_console) return null;
    if (opts.console_dir) |cd| {
        if (std.ascii.eqlIgnoreCase(cd, "none") or std.ascii.eqlIgnoreCase(cd, "off")) return null;
        var d = try Io.Dir.cwd().openDir(io, cd, .{});
        defer d.close(io);
        if (!fileExists(io, d, "index.html")) return error.ConsoleIndexNotFound;
        return try d.realPathFileAlloc(io, ".", a);
    }
    if (env.lookup("BURNISH_CONSOLE_DIR")) |raw_env| {
        const trimmed = std.mem.trim(u8, raw_env, " \t\r\n");
        if (trimmed.len != 0) {
            if (std.ascii.eqlIgnoreCase(trimmed, "none") or std.ascii.eqlIgnoreCase(trimmed, "off")) return null;
            if (Io.Dir.cwd().openDir(io, trimmed, .{})) |opened| {
                var d = opened;
                defer d.close(io);
                if (fileExists(io, d, "index.html")) return try d.realPathFileAlloc(io, ".", a);
            } else |_| {}
        }
    }

    const exe_dir = std.fs.path.dirname(exe_path) orelse ".";
    const candidates = [_][]const []const u8{
        &.{ exe_dir, "..", "share", "burnish", "console" },
        &.{ exe_dir, "..", "..", "ui", "dist" },
    };
    for (candidates) |parts| {
        const joined = try std.fs.path.join(a, parts);
        defer a.free(joined);
        if (Io.Dir.cwd().openDir(io, joined, .{})) |opened| {
            var d = opened;
            defer d.close(io);
            if (fileExists(io, d, "index.html")) {
                return try d.realPathFileAlloc(io, ".", a);
            }
        } else |_| {}
    }
    return null;
}

fn discoverTokenizerPlugins(a: A, io: Io, exe_path: []const u8, env: yaml_config.EnvLookup, opts: Options) ![][]u8 {
    if (opts.no_plugins) return &.{};
    if (env.lookup("BURNISH_TOKENIZER_PLUGINS")) |raw_env| {
        const trimmed = std.mem.trim(u8, raw_env, " \t\r\n");
        if (std.ascii.eqlIgnoreCase(trimmed, "none") or std.ascii.eqlIgnoreCase(trimmed, "off")) return &.{};
        if (trimmed.len != 0) {
            var list: std.ArrayList([]u8) = .empty;
            errdefer {
                for (list.items) |item| a.free(item);
                list.deinit(a);
            }
            var it = std.mem.splitScalar(u8, trimmed, ',');
            while (it.next()) |part| {
                const p = std.mem.trim(u8, part, " \t\r\n");
                if (p.len == 0) continue;
                try list.append(a, try a.dupe(u8, p));
            }
            return list.toOwnedSlice(a);
        }
    }

    const ext = switch (builtin.os.tag) {
        .macos => ".dylib",
        .windows => ".dll",
        else => ".so",
    };
    const exe_dir = std.fs.path.dirname(exe_path) orelse ".";
    const plugin_dir_path = if (env.lookup("BURNISH_PLUGIN_DIR")) |pd| blk: {
        const t = std.mem.trim(u8, pd, " \t\r\n");
        if (t.len != 0) break :blk try a.dupe(u8, t);
        break :blk try std.fs.path.join(a, &.{ exe_dir, "..", "lib", "burnish", "plugins" });
    } else try std.fs.path.join(a, &.{ exe_dir, "..", "lib", "burnish", "plugins" });
    defer a.free(plugin_dir_path);

    var pdir = Io.Dir.cwd().openDir(io, plugin_dir_path, .{ .iterate = true }) catch return &.{};
    defer pdir.close(io);
    const pdir_abs = try pdir.realPathFileAlloc(io, ".", a);
    defer a.free(pdir_abs);

    var found: std.ArrayList([]u8) = .empty;
    errdefer {
        for (found.items) |item| a.free(item);
        found.deinit(a);
    }
    var it = pdir.iterate();
    while (try it.next(io)) |entry| {
        if (entry.kind != .file and entry.kind != .sym_link) continue;
        if (!std.mem.startsWith(u8, entry.name, "libburnish_")) continue;
        if (!std.mem.endsWith(u8, entry.name, ext)) continue;
        try found.append(a, try std.fs.path.join(a, &.{ pdir_abs, entry.name }));
    }
    std.mem.sort([]u8, found.items, {}, struct {
        fn lt(_: void, lhs: []u8, rhs: []u8) bool {
            return std.mem.lessThan(u8, lhs, rhs);
        }
    }.lt);
    return found.toOwnedSlice(a);
}

fn lookupNonEmpty(env: yaml_config.EnvLookup, key: [:0]const u8) ?[]const u8 {
    const raw = env.lookup(key) orelse return null;
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    return if (trimmed.len != 0) trimmed else null;
}

fn parseEnvPort(env: yaml_config.EnvLookup, key: [:0]const u8, default_port: u16) !u16 {
    const raw = lookupNonEmpty(env, key) orelse return default_port;
    const p = std.fmt.parseInt(u16, raw, 10) catch return error.InvalidConfiguration;
    if (p == 0) return error.InvalidConfiguration;
    return p;
}

pub fn prepareHome(a: A, io: Io, opts: Options, env: yaml_config.EnvLookup) !PreparedHome {
    const home_rel = opts.home_dir orelse lookupNonEmpty(env, "BURNISH_HOME") orelse "burnish-data";
    var home_dir = try Io.Dir.cwd().createDirPathOpen(io, home_rel, .{});
    defer home_dir.close(io);
    const home_abs = try home_dir.realPathFileAlloc(io, ".", a);
    errdefer a.free(home_abs);

    {
        var data_dir = try home_dir.createDirPathOpen(io, "data", .{});
        data_dir.close(io);
    }
    const tls_perms: Io.File.Permissions = if (comptime builtin.os.tag != .windows) .fromMode(0o700) else .default_dir;
    var tls_dir = try home_dir.createDirPathOpen(io, "tls", .{
        .open_options = .{ .iterate = true },
        .permissions = tls_perms,
    });
    defer tls_dir.close(io);
    if (comptime builtin.os.tag != .windows) {
        try tls_dir.setPermissions(io, .fromMode(0o700));
    }

    const cli_bind_ip: ?[]const u8 = if (opts.bind) |raw| blk: {
        const norm = if (std.ascii.eqlIgnoreCase(raw, "localhost")) "127.0.0.1" else raw;
        _ = Io.net.IpAddress.parse(norm, 8080) catch return error.Usage;
        break :blk norm;
    } else null;
    const initial_bind_host = cli_bind_ip orelse "127.0.0.1";

    const http_port: ?u16 = if (opts.no_http)
        null
    else
        (opts.http_port orelse try parseEnvPort(env, "BURNISH_HTTP_PORT", 8080));
    const native_port: u16 = opts.native_port orelse try parseEnvPort(env, "BURNISH_NATIVE_PORT", 9000);
    const peer_port: u16 = opts.peer_port orelse try parseEnvPort(env, "BURNISH_PEER_PORT", 9101);
    const metrics_port: u16 = opts.metrics_port orelse try parseEnvPort(env, "BURNISH_METRICS_PORT", 9100);

    const security_enabled = switch (opts.auth_mode) {
        .enabled => true,
        .disabled => false,
        .auto => true,
    };

    const token_abs = try std.fs.path.join(a, &.{ home_abs, "tls", "client.token" });
    defer a.free(token_abs);

    var token_sha256_hex: [64]u8 = undefined;
    if (!fileExists(io, tls_dir, "client.token")) {
        var raw_tok: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &raw_tok);
        try io.randomSecure(&raw_tok);
        var tok_hex_nl: [65]u8 = undefined;
        defer std.crypto.secureZero(u8, &tok_hex_nl);
        const tok_hex = std.fmt.bytesToHex(raw_tok, .lower);
        @memcpy(tok_hex_nl[0..64], &tok_hex);
        tok_hex_nl[64] = '\n';
        try atomicWriteFileMode(io, tls_dir, "client.token", &tok_hex_nl, 0o600);
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(tok_hex_nl[0..64], &digest, .{});
        token_sha256_hex = std.fmt.bytesToHex(digest, .lower);
    } else {
        const existing_tok = try sdk.readSecretFile(a, io, token_abs, client_config.max_credential_file_bytes);
        defer {
            std.crypto.secureZero(u8, existing_tok);
            a.free(existing_tok);
        }
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(existing_tok, &digest, .{});
        token_sha256_hex = std.fmt.bytesToHex(digest, .lower);
    }

    const exe_path = if (opts.exe_path_override) |ov|
        try a.dupe(u8, ov)
    else
        try std.process.executablePathAlloc(io, a);
    defer a.free(exe_path);

    const discovered_console_dir = try discoverConsoleDir(a, io, exe_path, env, opts);
    defer if (discovered_console_dir) |cd| a.free(cd);

    const plugins = try discoverTokenizerPlugins(a, io, exe_path, env, opts);
    defer {
        for (plugins) |p| a.free(p);
        a.free(plugins);
    }

    const data_abs = try std.fs.path.join(a, &.{ home_abs, "data" });
    defer a.free(data_abs);
    const ca_abs = try std.fs.path.join(a, &.{ home_abs, "tls", "ca.pem" });
    errdefer a.free(ca_abs);
    const cert_abs = try std.fs.path.join(a, &.{ home_abs, "tls", "node.pem" });
    defer a.free(cert_abs);
    const key_abs = try std.fs.path.join(a, &.{ home_abs, "tls", "node-key.pem" });
    defer a.free(key_abs);
    const config_abs = try std.fs.path.join(a, &.{ home_abs, "burnish.yaml" });
    errdefer a.free(config_abs);
    const client_json_abs = try std.fs.path.join(a, &.{ home_abs, "client.json" });
    errdefer a.free(client_json_abs);

    var created_config = false;
    if (!fileExists(io, home_dir, "burnish.yaml")) {
        const default_cpus = std.Thread.getCpuCount() catch 2;
        const cpu_workers: usize = opts.cpu_workers orelse blk_w: {
            if (lookupNonEmpty(env, "BURNISH_CPU_WORKERS")) |raw_w| {
                const parsed = std.fmt.parseInt(usize, raw_w, 10) catch return error.InvalidConfiguration;
                if (parsed == 0) return error.InvalidConfiguration;
                break :blk_w parsed;
            }
            break :blk_w @min(@max(default_cpus, 2), 4);
        };
        const memory_limit = opts.memory_limit orelse lookupNonEmpty(env, "BURNISH_MEMORY_LIMIT") orelse "512Mi";
        const disk_limit = opts.disk_limit orelse lookupNonEmpty(env, "BURNISH_DISK_LIMIT") orelse "4Gi";
        const cluster_name = lookupNonEmpty(env, "BURNISH_CLUSTER_NAME") orelse "burnish";

        var addr_buf: [96]u8 = undefined;
        var y: std.ArrayList(u8) = .empty;
        defer y.deinit(a);

        try y.appendSlice(a, "cluster:\n  name: ");
        try appendYamlQuoted(&y, a, cluster_name);
        try y.appendSlice(a, "\n\nnode:\n  id: 1\n  data_dir: ");
        try appendYamlQuoted(&y, a, data_abs);
        try y.appendSlice(a, "\n\nnetwork:\n  native: ");
        try appendYamlQuoted(&y, a, try formatHostPort(&addr_buf, initial_bind_host, native_port));
        try y.appendSlice(a, "\n  peer: ");
        try appendYamlQuoted(&y, a, try formatHostPort(&addr_buf, initial_bind_host, peer_port));
        try y.appendSlice(a, "\n  metrics: ");
        try appendYamlQuoted(&y, a, try formatHostPort(&addr_buf, initial_bind_host, metrics_port));
        if (http_port) |hp| {
            try y.appendSlice(a, "\n  http: ");
            try appendYamlQuoted(&y, a, try formatHostPort(&addr_buf, initial_bind_host, hp));
            try y.print(a, "\n  http_workers: {d}\n  http_require_auth: {s}", .{
                cpu_workers,
                if (security_enabled) "true" else "false",
            });
            if (discovered_console_dir) |cd| {
                try y.appendSlice(a, "\n  http_console_dir: ");
                try appendYamlQuoted(&y, a, cd);
            }
        }
        try y.print(a, "\n\nresources:\n  cpu_workers: {d}\n  memory_limit: ", .{cpu_workers});
        try appendYamlQuoted(&y, a, memory_limit);
        try y.appendSlice(a, "\n  disk_limit: ");
        try appendYamlQuoted(&y, a, disk_limit);

        try y.print(a, "\n\nsecurity:\n  enabled: {s}\n  tls:\n    cert: ", .{
            if (security_enabled) "true" else "false",
        });
        try appendYamlQuoted(&y, a, cert_abs);
        try y.appendSlice(a, "\n    key: ");
        try appendYamlQuoted(&y, a, key_abs);
        if (security_enabled) {
            try y.appendSlice(a, "\n  credentials:\n    - client: \"local-cli\"\n      permissions: { read: true, write: true, admin: true }\n      token_sha256: \"");
            try y.appendSlice(a, &token_sha256_hex);
            try y.appendSlice(a, "\"");
        }
        try y.appendSlice(a, "\n\nlogging:\n  slow_query_ms: 500\n  slow_write_ms: 500\n  redact_sensitive: true\n");

        if (plugins.len != 0) {
            try y.appendSlice(a, "\ntokenizer_plugins:\n");
            for (plugins) |p| {
                try y.appendSlice(a, "  - ");
                try appendYamlQuoted(&y, a, p);
                try y.append(a, '\n');
            }
        }

        try atomicWriteFileMode(io, home_dir, "burnish.yaml", y.items, 0o600);
        created_config = true;
    }

    // Validate the resulting `burnish.yaml` through the single canonical config loader
    // and derive the effective native/HTTP endpoints for TLS SANs, `client.json`, & banner output.
    var loaded = try yaml_config.loadFromFileAndEnv(a, io, config_abs, env);
    defer loaded.deinit();
    _ = try serve.validateConfig(loaded.value);

    const native_host = try ipAddressHostAlloc(a, loaded.value.ingress.listen);
    errdefer a.free(native_host);
    const effective_native_port = loaded.value.ingress.listen.getPort();

    const effective_http_port: ?u16 = if (opts.no_http)
        null
    else if (opts.http_port) |hp|
        hp
    else if (loaded.value.http_listen) |hl|
        hl.getPort()
    else
        null;

    const http_host = if (cli_bind_ip) |cb|
        try a.dupe(u8, cb)
    else if (loaded.value.http_listen) |hl|
        try ipAddressHostAlloc(a, hl)
    else
        try a.dupe(u8, native_host);
    errdefer a.free(http_host);

    const effective_console_dir: ?[]u8 = if (opts.disablesConsole())
        null
    else if (opts.hasCustomConsoleDir())
        (if (discovered_console_dir) |cd| try a.dupe(u8, cd) else null)
    else if (loaded.value.http_console_dir) |hcd|
        try a.dupe(u8, hcd)
    else
        null;
    errdefer if (effective_console_dir) |cd| a.free(cd);

    var created_tls = false;
    if (!fileExists(io, tls_dir, "ca.pem") or
        !fileExists(io, tls_dir, "node.pem") or
        !fileExists(io, tls_dir, "node-key.pem"))
    {
        var pems = try cert_gen.generateLocalCaAndNodePem(a, native_host);
        defer pems.deinit(a);
        try atomicWriteFileMode(io, tls_dir, "ca.pem", pems.ca_pem, 0o644);
        try atomicWriteFileMode(io, tls_dir, "node.pem", pems.node_cert_pem, 0o644);
        try atomicWriteFileMode(io, tls_dir, "node-key.pem", pems.node_key_pem, 0o600);
        created_tls = true;
    }

    const has_admin_pw = lookupNonEmpty(env, "BURNISH_ADMIN_PASSWORD") != null;
    const effective_security = loaded.value.security_enabled or loaded.value.http_require_auth or
        loaded.value.credentials.len != 0 or opts.auth_mode == .enabled or has_admin_pw;

    const client_connect_host = connectHostForBind(native_host);

    const client_json_raw = try std.json.Stringify.valueAlloc(a, .{
        .client = .{
            .endpoint = .{
                .host = client_connect_host,
                .port = effective_native_port,
                .server_name = "localhost",
            },
            .trust = .{
                .file = ca_abs,
            },
            .credential_file = token_abs,
        },
    }, .{ .whitespace = .indent_2 });
    defer a.free(client_json_raw);
    const client_json_with_nl = try std.fmt.allocPrint(a, "{s}\n", .{client_json_raw});
    defer a.free(client_json_with_nl);
    try atomicWriteFileMode(io, home_dir, "client.json", client_json_with_nl, 0o600);

    // Self-verify `client.json` against the strict `client_config` parser.
    var parsed_client = try client_config.parseConfigSlice(a, client_json_with_nl);
    defer parsed_client.deinit();

    return .{
        .home_abs = home_abs,
        .config_abs = config_abs,
        .client_json_abs = client_json_abs,
        .ca_abs = ca_abs,
        .console_dir = effective_console_dir,
        .plugin_count = plugins.len,
        .created_config = created_config,
        .created_tls = created_tls,
        .security_enabled = effective_security,
        .native_host = native_host,
        .http_host = http_host,
        .http_port = effective_http_port,
        .native_port = effective_native_port,
    };
}

pub fn run(
    a: A,
    io: Io,
    args: []const []const u8,
    providers: []const Provider,
    out: *Io.Writer,
    diagnostics_file: Io.File,
) !void {
    const opts = try parseOptions(args);
    const env = yaml_config.EnvLookup.processEnv();
    var prep = try prepareHome(a, io, opts, env);
    defer prep.deinit(a);

    try out.print("[burnish up] directory={s} ({s})\n", .{
        prep.home_abs,
        if (prep.created_config) "initialized" else "reused burnish.yaml",
    });
    if (prep.http_port) |hp| {
        var http_ep_buf: [96]u8 = undefined;
        const http_ep = try formatHostPort(&http_ep_buf, connectHostForBind(prep.http_host), hp);
        if (prep.console_dir != null) {
            try out.print("  Console & Playground : http://{s}/\n", .{http_ep});
        }
        try out.print("  HTTP REST API        : http://{s}/v1/collections\n", .{http_ep});
    }
    var native_ep_buf: [96]u8 = undefined;
    const native_ep = try formatHostPort(&native_ep_buf, connectHostForBind(prep.native_host), prep.native_port);
    try out.print("  Native TLS SDK       : {s} (client config: {s})\n", .{
        native_ep,
        prep.client_json_abs,
    });
    try out.print("  Auth                 : {s}\n", .{
        if (prep.security_enabled)
            "enabled (Console user 'admin'; Bearer/SDK token in tls/client.token)"
        else
            "disabled (--no-auth local HTTP dev mode)",
    });
    try out.flush();

    if (opts.prepare_only) return;

    // Forward into canonical `serve.run` with any explicit runtime CLI overrides.
    var serve_args: std.ArrayList([]const u8) = .empty;
    defer serve_args.deinit(a);
    try serve_args.append(a, prep.config_abs);

    var http_bind_buf: [96]u8 = undefined;
    if (opts.no_http) {
        try serve_args.appendSlice(a, &.{ "--http-listen", "none" });
    } else if (opts.http_port != null or opts.bind != null) {
        if (prep.http_port) |hp| {
            const hb = try formatHostPort(&http_bind_buf, prep.http_host, hp);
            try serve_args.appendSlice(a, &.{ "--http-listen", hb });
        }
    }
    if (opts.disablesConsole()) {
        try serve_args.appendSlice(a, &.{ "--console-dir", "none" });
    } else if (opts.hasCustomConsoleDir()) {
        if (prep.console_dir) |cd| {
            try serve_args.appendSlice(a, &.{ "--console-dir", cd });
        }
    }
    if (opts.auth_mode == .enabled) {
        try serve_args.append(a, "--http-require-auth");
    }

    try serve.run(a, io, serve_args.items, providers, out, diagnostics_file);
}

test "burnish up prepareHome bootstraps private TLS, valid burnish.yaml, client.json, console/plugin discovery, and preserves edits on restart" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    // Create a mock installed prefix layout:
    //   <tmp>/prefix/bin/burnish
    //   <tmp>/prefix/share/burnish/console/index.html
    //   <tmp>/prefix/lib/burnish/plugins/libburnish_bmo_ko.<dylib|so>
    const ext = switch (builtin.os.tag) {
        .macos => ".dylib",
        .windows => ".dll",
        else => ".so",
    };
    {
        var bin_d = try tmp.dir.createDirPathOpen(io, "prefix/bin", .{});
        bin_d.close(io);
        var con_d = try tmp.dir.createDirPathOpen(io, "prefix/share/burnish/console", .{});
        defer con_d.close(io);
        try con_d.writeFile(io, .{ .sub_path = "index.html", .data = "<!doctype html><title>Burnish</title>" });
        var plg_d = try tmp.dir.createDirPathOpen(io, "prefix/lib/burnish/plugins", .{});
        defer plg_d.close(io);
        const plg_name = try std.fmt.allocPrint(a, "libburnish_bmo_ko{s}", .{ext});
        defer a.free(plg_name);
        try plg_d.writeFile(io, .{ .sub_path = plg_name, .data = "stub" });
    }

    const root_abs = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(root_abs);
    const fake_exe = try std.fs.path.join(a, &.{ root_abs, "prefix", "bin", "burnish" });
    defer a.free(fake_exe);
    const db_dir = try std.fs.path.join(a, &.{ root_abs, "mydb" });
    defer a.free(db_dir);

    const empty_env = yaml_config.EnvLookup.empty();

    // 1. First boot default: secure-by-default (`security_enabled == true`) + auto-discovered console & plugin.
    var prep1 = try prepareHome(a, io, .{
        .home_dir = db_dir,
        .http_port = 18080,
        .native_port = 19000,
        .peer_port = 19101,
        .metrics_port = 19100,
        .prepare_only = true,
        .exe_path_override = fake_exe,
    }, empty_env);
    defer prep1.deinit(a);

    try std.testing.expect(prep1.created_config);
    try std.testing.expect(prep1.created_tls);
    try std.testing.expect(prep1.security_enabled);
    try std.testing.expect(prep1.console_dir != null);
    try std.testing.expectEqual(@as(usize, 1), prep1.plugin_count);
    try std.testing.expectEqual(@as(?u16, 18080), prep1.http_port);
    try std.testing.expectEqual(@as(u16, 19000), prep1.native_port);

    if (comptime builtin.os.tag != .windows) {
        const tls_path = try std.fs.path.join(a, &.{ db_dir, "tls" });
        defer a.free(tls_path);
        var td = try Io.Dir.cwd().openDir(io, tls_path, .{ .iterate = true });
        defer td.close(io);
        const dst = try td.stat(io);
        try std.testing.expectEqual(@as(std.posix.mode_t, 0), dst.permissions.toMode() & 0o077);

        const key_path = try std.fs.path.join(a, &.{ db_dir, "tls", "node-key.pem" });
        defer a.free(key_path);
        const kf = try Io.Dir.cwd().openFile(io, key_path, .{});
        defer kf.close(io);
        const st = try kf.stat(io);
        try std.testing.expectEqual(@as(std.posix.mode_t, 0), st.permissions.toMode() & 0o077);
    }

    const key_file_path = try std.fs.path.join(a, &.{ db_dir, "tls", "node-key.pem" });
    defer a.free(key_file_path);
    const saved_key = try Io.Dir.cwd().readFileAllocOptions(io, key_file_path, a, .limited(64 * 1024), .of(u8), 0);
    defer a.free(saved_key);

    // 2. Second run on the same directory preserves TLS key and burnish.yaml untouched.
    var prep2 = try prepareHome(a, io, .{
        .home_dir = db_dir,
        .prepare_only = true,
        .exe_path_override = fake_exe,
    }, empty_env);
    defer prep2.deinit(a);
    try std.testing.expect(!prep2.created_config);
    try std.testing.expect(!prep2.created_tls);
    const saved_key_after = try Io.Dir.cwd().readFileAllocOptions(io, key_file_path, a, .limited(64 * 1024), .of(u8), 0);
    defer a.free(saved_key_after);
    try std.testing.expectEqualStrings(saved_key, saved_key_after);

    // 3. Explicit `--no-auth` disables security and omits `credentials:` for open local HTTP testing.
    const open_dir = try std.fs.path.join(a, &.{ root_abs, "opendb" });
    defer a.free(open_dir);
    var prep_open = try prepareHome(a, io, .{
        .home_dir = open_dir,
        .auth_mode = .disabled,
        .prepare_only = true,
        .exe_path_override = fake_exe,
    }, empty_env);
    defer prep_open.deinit(a);
    try std.testing.expect(!prep_open.security_enabled);

    // 4. Non-default `--bind` (e.g. `192.168.1.10`) + `--no-console` on first boot MUST be preserved
    //    across no-arg restart (`client.json` keeps `"host": "192.168.1.10"` and `console_dir` stays `null`).
    const lan_dir = try std.fs.path.join(a, &.{ root_abs, "landb" });
    defer a.free(lan_dir);
    {
        var prep_lan1 = try prepareHome(a, io, .{
            .home_dir = lan_dir,
            .bind = "192.168.1.10",
            .http_port = 18082,
            .native_port = 19002,
            .no_console = true,
            .prepare_only = true,
            .exe_path_override = fake_exe,
        }, empty_env);
        defer prep_lan1.deinit(a);
        try std.testing.expectEqualStrings("192.168.1.10", prep_lan1.native_host);
        try std.testing.expectEqualStrings("192.168.1.10", prep_lan1.http_host);
        try std.testing.expect(prep_lan1.console_dir == null);
    }
    {
        var prep_lan2 = try prepareHome(a, io, .{
            .home_dir = lan_dir,
            .prepare_only = true,
            .exe_path_override = fake_exe,
        }, empty_env);
        defer prep_lan2.deinit(a);
        try std.testing.expect(!prep_lan2.created_config);
        try std.testing.expectEqualStrings("192.168.1.10", prep_lan2.native_host);
        try std.testing.expectEqualStrings("192.168.1.10", prep_lan2.http_host);
        try std.testing.expect(prep_lan2.console_dir == null);

        const cj_raw = try Io.Dir.cwd().readFileAllocOptions(io, prep_lan2.client_json_abs, a, .limited(64 * 1024), .of(u8), 0);
        defer a.free(cj_raw);
        var parsed_cj = try client_config.parseConfigSlice(a, cj_raw);
        defer parsed_cj.deinit();
        try std.testing.expectEqualStrings("192.168.1.10", parsed_cj.value.client.endpoint.host);
        try std.testing.expectEqual(@as(u16, 19002), parsed_cj.value.client.endpoint.port);
    }

    // 5. `--console-dir none` on an existing console-enabled directory disables `console_dir` AND
    //    `serve --admission-plan --console-dir none` succeeds without `error.InvalidConsoleDir`.
    {
        var prep_nocon = try prepareHome(a, io, .{
            .home_dir = db_dir,
            .console_dir = "none",
            .prepare_only = true,
            .exe_path_override = fake_exe,
        }, empty_env);
        defer prep_nocon.deinit(a);
        try std.testing.expect(prep_nocon.console_dir == null);

        var out_buf: [4096]u8 = undefined;
        var out_w = Io.Writer.fixed(&out_buf);
        try serve.run(a, io, &.{ prep_nocon.config_abs, "--admission-plan", "--console-dir", "none" }, &.{}, &out_w, Io.File.stderr());
        try std.testing.expect(std.mem.indexOf(u8, out_w.buffered(), "\"architecture\":\"unified_multiraft_hlc\"") != null);
    }
}
