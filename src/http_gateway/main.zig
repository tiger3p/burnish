//! Standalone `burnish-http` executable (`ZS-267`, multi-seed failover `ZS-288`,
//! commercial GA hardening `ZS-293`).
//!
//! Pure consumer of `burnish_client` SDK (zero Core or product imports).
//! Accepts either a JSON config path (`burnish-http config.json`) or CLI flags:
//!   --listen 127.0.0.1:8080
//!   --endpoint 127.0.0.1:9000   (repeatable or comma-separated; alias --endpoints)
//!   --server-name localhost
//!   --trust path/to/ca.pem
//!   --credential <secret>       (or --credential-file <path>)
//!   [--tls-cert <cert.pem> --tls-key <key.pem>]
//!   [--keep-alive-ms 30000]
//!   [--max-requests-per-conn 1000]
//!   [--max-connections 256]
//!   [--min-compress-bytes 256]
//!   [--cors-origin <origin|*>   (repeatable or comma-separated)]
//!   [--rate-limit-rps <n> [--rate-limit-burst <n>]]
//!   [--access-log <path>]
//!   [--auth-token <client_id>:<read|write|admin,...>:<bearer_secret>]
//!   [--domain <32-hex>]
//!   [--expected-client <name>]
//!   [--session-secret-file <path>] (or BURNISH_HTTP_SESSION_SECRET env var)
//!   [--cluster-metrics <ip:port>]
//!   [--console-dir <path>]
//!   [--no-playground]
//!   [--workers 4]
//!   [--max-body-bytes 4194304]
const std = @import("std");
const sdk = @import("burnish_client");
const gw = @import("http_gateway");
const Sha256 = std.crypto.hash.sha2.Sha256;

const ConfigAuthToken = struct {
    client_id: []const u8,
    /// Either raw `token` (hashed in memory & wiped) or pre-hashed 64-hex `token_sha256`.
    token: ?[]const u8 = null,
    token_sha256: ?[]const u8 = null,
    permissions: gw.security.Permissions = .{},
    kinds: ?[]const []const u8 = null,
    rate_limit_rps: ?u32 = null,
    rate_limit_burst: ?u32 = null,
    /// Optional dedicated upstream Burnish cluster credential bound to this token.
    upstream_credential: ?[]const u8 = null,
    upstream_credential_file: ?[]const u8 = null,
    upstream_expected_client: ?[]const u8 = null,
};

const ConfigFile = struct {
    listen: []const u8 = "127.0.0.1:8080",
    endpoint_host: ?[]const u8 = null,
    endpoint_port: u16 = 0,
    endpoints: ?[]const []const u8 = null,
    server_name: ?[]const u8 = null,
    trust_file: []const u8,
    credential: ?[]const u8 = null,
    credential_file: ?[]const u8 = null,
    expected_domain: ?[]const u8 = null,
    expected_client: ?[]const u8 = null,
    workers: usize = 4,
    max_connections: usize = gw.server.default_max_connections,
    max_body_bytes: usize = gw.server.default_max_body_bytes,
    io_timeout_ns: u64 = gw.server.default_io_timeout_ns,
    keep_alive_timeout_ns: u64 = gw.server.default_keep_alive_timeout_ns,
    max_requests_per_conn: u32 = gw.server.default_max_requests_per_conn,
    min_compress_bytes: usize = gw.compress.default_min_compress_bytes,
    tls_cert_file: ?[]const u8 = null,
    tls_key_file: ?[]const u8 = null,
    tls_certificate_bytes: usize = 64 * 1024,
    cors_origins: ?[]const []const u8 = null,
    cors_allow_methods: ?[]const u8 = null,
    cors_allow_headers: ?[]const u8 = null,
    cors_expose_headers: ?[]const u8 = null,
    cors_max_age_seconds: u32 = 86400,
    rate_limit_rps: u32 = 0,
    rate_limit_burst: u32 = 0,
    access_log_path: ?[]const u8 = null,
    auth_tokens: ?[]const ConfigAuthToken = null,
    require_auth: bool = false,
    session_secret_file: ?[]const u8 = null,
    heap_bytes: usize = 64 * 1024 * 1024,
    active_calls: usize = 32,
    connections: usize = 4,
    frame_bytes: usize = 256 * 1024,
    input_limit_bytes: usize = 4 * 1024 * 1024,
    response_bytes: usize = 16 * 1024 * 1024,
    deadline_ns: u64 = 30 * std.time.ns_per_s,
    enable_playground: bool = true,
    console_dir: ?[]const u8 = null,
    cluster_metrics: ?[]const u8 = null,
};

fn dupePathZ(a: std.mem.Allocator, path: []const u8) ![:0]u8 {
    if (path.len == 0 or std.mem.indexOfScalar(u8, path, 0) != null) return error.InvalidConfiguration;
    return a.dupeSentinel(u8, path, 0);
}

fn scrubParsedConfig(c: ConfigFile) void {
    if (c.credential) |raw_c| std.crypto.secureZero(u8, @constCast(raw_c));
    if (c.auth_tokens) |cfg_tokens| {
        for (cfg_tokens) |ct| {
            if (ct.token) |raw_tok| std.crypto.secureZero(u8, @constCast(raw_tok));
            if (ct.upstream_credential) |raw_uc| std.crypto.secureZero(u8, @constCast(raw_uc));
        }
    }
}

fn readSecretFile(a: std.mem.Allocator, io: std.Io, path: []const u8) ![]u8 {
    return sdk.readSecretFile(a, io, path, 16 * 1024) catch |err| switch (err) {
        error.SecretFileTooLarge => error.CredentialTooLarge,
        error.SecretFileEmpty => error.InvalidCredentialFile,
        error.SecretFileChanged => error.CredentialChanged,
        else => err,
    };
}

/// Parse `--auth-token <client_id>:<roles>:<bearer_secret>` CLI shorthand.
fn parseCliAuthToken(spec: []const u8) !gw.security.TokenBinding {
    const c1 = std.mem.indexOfScalar(u8, spec, ':') orelse return error.Usage;
    const rest = spec[c1 + 1 ..];
    const c2 = std.mem.indexOfScalar(u8, rest, ':') orelse return error.Usage;
    const client_id = spec[0..c1];
    const roles_str = rest[0..c2];
    const secret = rest[c2 + 1 ..];
    if (client_id.len == 0 or client_id.len > 128 or roles_str.len == 0 or secret.len == 0) return error.Usage;
    for (client_id) |ch| if (ch <= 0x20 or ch >= 0x7f) return error.Usage;

    var perms = gw.security.Permissions{ .read = false, .write = false, .delete = null, .admin = false };
    var rit = std.mem.splitScalar(u8, roles_str, ',');
    while (rit.next()) |role_raw| {
        const r = std.mem.trim(u8, role_raw, " \t");
        if (std.mem.eql(u8, r, "read")) {
            perms.read = true;
        } else if (std.mem.eql(u8, r, "write")) {
            perms.write = true;
        } else if (std.mem.eql(u8, r, "delete")) {
            perms.delete = true;
        } else if (std.mem.eql(u8, r, "admin")) {
            perms.admin = true;
        } else return error.Usage;
    }

    var digest: [32]u8 = undefined;
    Sha256.hash(secret, &digest, .{});
    return .{
        .client_id = client_id,
        .token_sha256 = digest,
        .permissions = perms,
    };
}

var stop_fd = std.atomic.Value(std.posix.fd_t).init(-1);
var sig_pending = std.atomic.Value(u8).init(0);
const sig_stop_bit: u8 = 1;
const sig_reload_bit: u8 = 2;

fn handleSignal(sig: std.posix.SIG) callconv(.c) void {
    const saved = std.c._errno().*;
    const fd = stop_fd.load(.monotonic);
    if (fd >= 0) {
        const bit: u8 = if (sig == .HUP) sig_reload_bit else sig_stop_bit;
        _ = sig_pending.fetchOr(bit, .monotonic);
        _ = std.c.write(fd, "x", 1);
    }
    std.c._errno().* = saved;
}

pub fn main(init: std.process.Init) !void {
    const ht = @import("heap_tune");
    ht.configureProcessAllocator();
    const a = ht.processAllocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(a);
    defer a.free(args);

    var listen_str: []const u8 = "127.0.0.1:8080";
    var raw_endpoints: std.ArrayList(struct { host: []const u8, port: u16 }) = .empty;
    defer raw_endpoints.deinit(a);
    var server_name: ?[]const u8 = null;
    var trust_file: ?[]const u8 = null;
    var credential: ?[]const u8 = null;
    var credential_file: ?[]const u8 = null;
    var domain_hex: ?[]const u8 = null;
    var expected_client: ?[]const u8 = null;
    var workers: usize = 4;
    var max_connections: usize = gw.server.default_max_connections;
    var max_body_bytes: usize = gw.server.default_max_body_bytes;
    var io_timeout_ns: u64 = gw.server.default_io_timeout_ns;
    var keep_alive_timeout_ns: u64 = gw.server.default_keep_alive_timeout_ns;
    var max_requests_per_conn: u32 = gw.server.default_max_requests_per_conn;
    var min_compress_bytes: usize = gw.compress.default_min_compress_bytes;
    var tls_cert_file: ?[]const u8 = null;
    var tls_key_file: ?[]const u8 = null;
    var tls_certificate_bytes: usize = 64 * 1024;
    var cors_origins_list: std.ArrayList([]const u8) = .empty;
    defer cors_origins_list.deinit(a);
    var cors_cfg = gw.security.CorsConfig{};
    var rate_limit_rps: u32 = 0;
    var rate_limit_burst: u32 = 0;
    var access_log_path: ?[]const u8 = null;
    var require_auth: bool = false;
    var session_secret_file: ?[]const u8 = null;
    var cli_bindings: std.ArrayList(gw.security.TokenBinding) = .empty;
    defer cli_bindings.deinit(a);

    var heap_bytes: usize = 64 * 1024 * 1024;
    var active_calls: usize = 32;
    var connections: usize = 4;
    var frame_bytes: usize = 256 * 1024;
    var input_limit_bytes: usize = 4 * 1024 * 1024;
    var response_bytes: usize = 16 * 1024 * 1024;
    var deadline_ns: u64 = 30 * std.time.ns_per_s;
    var enable_playground: bool = true;
    var console_dir: ?[]const u8 = null;
    var cluster_metrics_str: ?[]const u8 = null;

    var cfg_scrub = sdk.json_fmt.ScrubbingAllocator.init(a);
    var parsed_cfg: ?std.json.Parsed(ConfigFile) = null;
    defer if (parsed_cfg) |*pc| {
        scrubParsedConfig(pc.value);
        pc.deinit();
    };

    var arg_idx: usize = 1;
    if (args.len >= 2 and !std.mem.startsWith(u8, args[1], "--")) {
        arg_idx = 2;
        const max_config_bytes: usize = 4 * 1024 * 1024;
        const f = try std.Io.Dir.cwd().openFile(io, args[1], .{});
        defer f.close(io);
        const len = std.math.cast(usize, try f.length(io)) orelse return error.ConfigurationTooLarge;
        if (len > max_config_bytes) return error.ConfigurationTooLarge;
        const raw = try a.alloc(u8, len);
        defer {
            std.crypto.secureZero(u8, raw);
            a.free(raw);
        }
        if (try f.readPositionalAll(io, raw, 0) != len) return error.ConfigurationChanged;
        parsed_cfg = try std.json.parseFromSlice(ConfigFile, cfg_scrub.allocator(), raw, .{
            .allocate = .alloc_always,
            .ignore_unknown_fields = false,
            .duplicate_field_behavior = .@"error",
        });
        const c = parsed_cfg.?.value;
        if (c.credential != null and c.credential_file != null) return error.InvalidConfiguration;
        listen_str = c.listen;
        if (c.endpoints) |eps| {
            for (eps) |spec| {
                const hp = try gw.http_parse.parseHostPort(spec);
                try raw_endpoints.append(a, .{ .host = hp.host, .port = hp.port });
            }
        }
        if (c.endpoint_host) |eh| {
            if (c.endpoint_port == 0) return error.Usage;
            try raw_endpoints.append(a, .{ .host = eh, .port = c.endpoint_port });
        }
        server_name = c.server_name;
        trust_file = c.trust_file;
        credential = c.credential;
        credential_file = c.credential_file;
        domain_hex = c.expected_domain;
        expected_client = c.expected_client;
        workers = c.workers;
        max_connections = c.max_connections;
        max_body_bytes = c.max_body_bytes;
        io_timeout_ns = c.io_timeout_ns;
        keep_alive_timeout_ns = c.keep_alive_timeout_ns;
        max_requests_per_conn = c.max_requests_per_conn;
        min_compress_bytes = c.min_compress_bytes;
        tls_cert_file = c.tls_cert_file;
        tls_key_file = c.tls_key_file;
        tls_certificate_bytes = c.tls_certificate_bytes;
        if (c.cors_origins) |co| {
            for (co) |item| try cors_origins_list.append(a, item);
        }
        if (c.cors_allow_methods) |m| cors_cfg.allow_methods = m;
        if (c.cors_allow_headers) |h| cors_cfg.allow_headers = h;
        if (c.cors_expose_headers) |eh| cors_cfg.expose_headers = eh;
        cors_cfg.max_age_seconds = c.cors_max_age_seconds;
        rate_limit_rps = c.rate_limit_rps;
        rate_limit_burst = c.rate_limit_burst;
        access_log_path = c.access_log_path;
        require_auth = c.require_auth;
        session_secret_file = c.session_secret_file;
        heap_bytes = c.heap_bytes;
        active_calls = c.active_calls;
        connections = c.connections;
        frame_bytes = c.frame_bytes;
        input_limit_bytes = c.input_limit_bytes;
        response_bytes = c.response_bytes;
        deadline_ns = c.deadline_ns;
        enable_playground = c.enable_playground;
        console_dir = c.console_dir;
        cluster_metrics_str = c.cluster_metrics;
    }

    var cli_endpoints_cleared = false;
    var cli_cors_cleared = false;
    var cli_saw_credential = false;
    var cli_saw_credential_file = false;
    var i: usize = arg_idx;
    while (i < args.len) {
        const flag = args[i];
        if (std.mem.eql(u8, flag, "--no-playground")) {
            enable_playground = false;
            i += 1;
            continue;
        }
        if (std.mem.eql(u8, flag, "--require-auth")) {
            require_auth = true;
            i += 1;
            continue;
        }
        if (i + 1 >= args.len) return error.Usage;
        const val = args[i + 1];
        i += 2;
        if (std.mem.eql(u8, flag, "--listen")) {
            listen_str = val;
        } else if (std.mem.eql(u8, flag, "--endpoint") or std.mem.eql(u8, flag, "--endpoints")) {
            if (!cli_endpoints_cleared) {
                raw_endpoints.clearRetainingCapacity();
                cli_endpoints_cleared = true;
            }
            var it = std.mem.splitScalar(u8, val, ',');
            while (it.next()) |part| {
                const trimmed = std.mem.trim(u8, part, " \t");
                if (trimmed.len == 0) return error.Usage;
                const hp = try gw.http_parse.parseHostPort(trimmed);
                try raw_endpoints.append(a, .{ .host = hp.host, .port = hp.port });
            }
        } else if (std.mem.eql(u8, flag, "--server-name")) {
            server_name = val;
        } else if (std.mem.eql(u8, flag, "--trust")) {
            trust_file = val;
        } else if (std.mem.eql(u8, flag, "--credential")) {
            if (cli_saw_credential_file) return error.Usage;
            cli_saw_credential = true;
            credential = val;
            credential_file = null;
        } else if (std.mem.eql(u8, flag, "--credential-file")) {
            if (cli_saw_credential) return error.Usage;
            cli_saw_credential_file = true;
            credential_file = val;
            credential = null;
        } else if (std.mem.eql(u8, flag, "--tls-cert")) {
            tls_cert_file = val;
        } else if (std.mem.eql(u8, flag, "--tls-key")) {
            tls_key_file = val;
        } else if (std.mem.eql(u8, flag, "--keep-alive-ms")) {
            keep_alive_timeout_ns = std.math.mul(u64, try std.fmt.parseInt(u64, val, 10), std.time.ns_per_ms) catch return error.Usage;
        } else if (std.mem.eql(u8, flag, "--max-requests-per-conn")) {
            max_requests_per_conn = try std.fmt.parseInt(u32, val, 10);
        } else if (std.mem.eql(u8, flag, "--max-connections")) {
            max_connections = try std.fmt.parseInt(usize, val, 10);
        } else if (std.mem.eql(u8, flag, "--min-compress-bytes")) {
            min_compress_bytes = try std.fmt.parseInt(usize, val, 10);
        } else if (std.mem.eql(u8, flag, "--cors-origin")) {
            if (!cli_cors_cleared) {
                cors_origins_list.clearRetainingCapacity();
                cli_cors_cleared = true;
            }
            var cit = std.mem.splitScalar(u8, val, ',');
            while (cit.next()) |orig_raw| {
                const trimmed = std.mem.trim(u8, orig_raw, " \t");
                if (trimmed.len == 0) return error.Usage;
                try cors_origins_list.append(a, trimmed);
            }
        } else if (std.mem.eql(u8, flag, "--rate-limit-rps")) {
            rate_limit_rps = try std.fmt.parseInt(u32, val, 10);
        } else if (std.mem.eql(u8, flag, "--rate-limit-burst")) {
            rate_limit_burst = try std.fmt.parseInt(u32, val, 10);
        } else if (std.mem.eql(u8, flag, "--access-log")) {
            access_log_path = val;
        } else if (std.mem.eql(u8, flag, "--auth-token")) {
            try cli_bindings.append(a, try parseCliAuthToken(val));
        } else if (std.mem.eql(u8, flag, "--domain")) {
            domain_hex = val;
        } else if (std.mem.eql(u8, flag, "--expected-client")) {
            expected_client = val;
        } else if (std.mem.eql(u8, flag, "--session-secret-file")) {
            session_secret_file = val;
        } else if (std.mem.eql(u8, flag, "--cluster-metrics")) {
            cluster_metrics_str = val;
        } else if (std.mem.eql(u8, flag, "--console-dir")) {
            console_dir = if (std.ascii.eqlIgnoreCase(val, "none") or std.ascii.eqlIgnoreCase(val, "off"))
                null
            else
                val;
        } else if (std.mem.eql(u8, flag, "--workers")) {
            workers = try std.fmt.parseInt(usize, val, 10);
        } else if (std.mem.eql(u8, flag, "--max-body-bytes")) {
            max_body_bytes = try std.fmt.parseInt(usize, val, 10);
        } else if (std.mem.eql(u8, flag, "--io-timeout-ms")) {
            io_timeout_ns = std.math.mul(u64, try std.fmt.parseInt(u64, val, 10), std.time.ns_per_ms) catch return error.Usage;
        } else if (std.mem.eql(u8, flag, "--heap-mb")) {
            heap_bytes = std.math.mul(usize, try std.fmt.parseInt(usize, val, 10), 1024 * 1024) catch return error.Usage;
        } else if (std.mem.eql(u8, flag, "--active-calls")) {
            active_calls = try std.fmt.parseInt(usize, val, 10);
        } else if (std.mem.eql(u8, flag, "--connections")) {
            connections = try std.fmt.parseInt(usize, val, 10);
        } else if (std.mem.eql(u8, flag, "--frame-bytes")) {
            frame_bytes = try std.fmt.parseInt(usize, val, 10);
        } else if (std.mem.eql(u8, flag, "--input-limit-bytes")) {
            input_limit_bytes = try std.fmt.parseInt(usize, val, 10);
        } else if (std.mem.eql(u8, flag, "--response-bytes")) {
            response_bytes = try std.fmt.parseInt(usize, val, 10);
        } else if (std.mem.eql(u8, flag, "--deadline-ms")) {
            deadline_ns = std.math.mul(u64, try std.fmt.parseInt(u64, val, 10), std.time.ns_per_ms) catch return error.Usage;
        } else return error.Usage;
    }

    // `--tls-cert` and `--tls-key` MUST be supplied together.
    if ((tls_cert_file != null) != (tls_key_file != null)) return error.Usage;
    const tls_cert_z: ?[:0]u8 = if (tls_cert_file) |p| try dupePathZ(a, p) else null;
    defer if (tls_cert_z) |z| a.free(z);
    const tls_key_z: ?[:0]u8 = if (tls_key_file) |p| try dupePathZ(a, p) else null;
    defer if (tls_key_z) |z| a.free(z);

    var cred_owned: ?[]u8 = null;
    defer if (cred_owned) |b| {
        std.crypto.secureZero(u8, b);
        a.free(b);
    };
    if (credential == null and credential_file != null) {
        cred_owned = try readSecretFile(a, io, credential_file.?);
        credential = cred_owned.?;
    }

    var session_secret: ?[32]u8 = null;
    defer if (session_secret) |*s| std.crypto.secureZero(u8, s);
    if (session_secret_file) |ssf| {
        const raw_ss = try readSecretFile(a, io, ssf);
        defer {
            std.crypto.secureZero(u8, raw_ss);
            a.free(raw_ss);
        }
        session_secret = try gw.auth.SessionSigner.deriveSecretFromSlice(raw_ss);
    } else if (comptime @import("builtin").os.tag != .windows) {
        if (std.c.getenv("BURNISH_HTTP_SESSION_SECRET")) |ptr| {
            const raw_ss = std.mem.trim(u8, std.mem.span(ptr), " \t\r\n");
            if (raw_ss.len != 0) {
                session_secret = try gw.auth.SessionSigner.deriveSecretFromSlice(raw_ss);
            }
        }
    }

    if (raw_endpoints.items.len == 0) return error.Usage;
    const trust = trust_file orelse return error.Usage;
    const cred = credential orelse return error.Usage;
    if (workers == 0 or workers > 64 or max_connections == 0 or max_connections > 4096 or
        max_body_bytes == 0 or io_timeout_ns == 0 or max_requests_per_conn == 0 or
        input_limit_bytes == 0 or response_bytes == 0 or deadline_ns == 0)
    {
        return error.Usage;
    }

    const sdk_endpoints = try a.alloc(sdk.protocol.routing.Endpoint, raw_endpoints.items.len);
    defer a.free(sdk_endpoints);
    for (raw_endpoints.items, 0..) |ep, idx| {
        if (ep.port == 0) return error.Usage;
        sdk_endpoints[idx] = .{
            .host = ep.host,
            .port = ep.port,
            .server_name = server_name orelse ep.host,
        };
    }

    const lhp = try gw.http_parse.parseHostPort(listen_str);
    const bind_addr = try std.Io.net.IpAddress.parse(lhp.host, lhp.port);
    var cluster_metrics_addr: ?std.Io.net.IpAddress = null;
    var cluster_metrics_host: ?gw.server.ClusterMetricsHost = null;
    if (cluster_metrics_str) |cms| {
        const cmhp = try gw.http_parse.parseHostPort(cms);
        if (cmhp.port == 0) return error.Usage;
        if (std.Io.net.IpAddress.parse(cmhp.host, cmhp.port)) |ip| {
            cluster_metrics_addr = ip;
        } else |_| {
            _ = std.Io.net.HostName.init(cmhp.host) catch return error.Usage;
            cluster_metrics_host = .{ .host = cmhp.host, .port = cmhp.port };
        }
    }
    const expected_domain: ?[16]u8 = if (domain_hex) |dh| try gw.json_out.decodeHexFixed(16, dh) else null;

    const trust_z = try dupePathZ(a, trust);
    defer a.free(trust_z);

    const makeClientOpts = struct {
        fn build(
            eps: []const sdk.protocol.routing.Endpoint,
            tz: [:0]const u8,
            secret: []const u8,
            exp_dom: ?[16]u8,
            exp_cli: ?[]const u8,
            hb: usize,
            ac: usize,
            conns: usize,
            fb: usize,
            w: usize,
            il: usize,
            rb: usize,
            dl: u64,
        ) !sdk.Options {
            const wc = @max(@min(w, 16), 1);
            return .{
                .endpoints = eps,
                .trust = .{ .file = tz },
                .credential = secret,
                .expected_domain = exp_dom,
                .expected_client = exp_cli,
                .heap_bytes = hb,
                .active_calls = ac,
                .connections = conns,
                .frame_bytes = fb,
                .worker_count = wc,
                .stack_bytes = try sdk.Client.stackBytes(wc),
                .handshake_ns = 10 * std.time.ns_per_s,
                .drain_ns = 5 * std.time.ns_per_s,
                .certificate_bytes = 64 * 1024,
                .default_input_limit = il,
                .default_response_bytes = rb,
                .default_deadline_ns = dl,
            };
        }
    }.build;

    const client = try sdk.Client.create(a, io, try makeClientOpts(
        sdk_endpoints,
        trust_z,
        cred,
        expected_domain,
        expected_client,
        heap_bytes,
        active_calls,
        connections,
        frame_bytes,
        workers,
        input_limit_bytes,
        response_bytes,
        deadline_ns,
    ));

    const BoundUpstream = struct {
        cred_hash: [32]u8,
        expected_client: ?[]const u8,
        client: *sdk.Client,
    };
    var extra_clients: std.ArrayList(BoundUpstream) = .empty;
    var gateway: ?*gw.Gateway = null;
    defer {
        // Stop HTTP accept/sockets and close all SDK clients BEFORE joining HTTP workers so
        // any worker blocked inside `callSyncCompletion` wakes immediately on SIGTERM.
        if (gateway) |g| g.stop();
        client.close();
        for (extra_clients.items) |ec| ec.client.close();
        if (gateway) |g| g.destroy();
        for (extra_clients.items) |ec| {
            ec.client.join() catch |err| std.log.err("burnish-http bound client join failed: {s}", .{@errorName(err)});
            ec.client.destroy() catch |err| std.log.err("burnish-http bound client destroy failed (resource leak): {s}", .{@errorName(err)});
        }
        extra_clients.deinit(a);
        client.join() catch |err| std.log.err("burnish-http primary client join failed: {s}", .{@errorName(err)});
        client.destroy() catch |err| std.log.err("burnish-http primary client destroy failed (resource leak): {s}", .{@errorName(err)});
    }
    try client.awaitReady();

    // Build validated gateway `TokenBinding` table (deduplicating any bound upstream `sdk.Client`s).
    if (parsed_cfg) |pc| {
        if (pc.value.auth_tokens) |cfg_tokens| {
            // Fail-closed: an explicit `"auth_tokens": []` array in config must never silently
            // fall back to unauthenticated single-client mode.
            if (cfg_tokens.len == 0) return error.InvalidConfiguration;
            for (cfg_tokens) |ct| {
                if (ct.client_id.len == 0 or ct.client_id.len > 128) return error.InvalidConfiguration;
                for (ct.client_id) |ch| if (ch <= 0x20 or ch >= 0x7f) return error.InvalidConfiguration;
                if ((ct.token != null) == (ct.token_sha256 != null)) return error.InvalidConfiguration;
                var tok_hash: [32]u8 = undefined;
                if (ct.token) |raw_tok| {
                    if (raw_tok.len == 0) return error.InvalidConfiguration;
                    Sha256.hash(raw_tok, &tok_hash, .{});
                    std.crypto.secureZero(u8, @constCast(raw_tok));
                } else {
                    tok_hash = try gw.json_out.decodeHexFixed(32, ct.token_sha256.?);
                }
                for (cli_bindings.items) |prev_b| {
                    if (std.crypto.timing_safe.eql([32]u8, prev_b.token_sha256, tok_hash)) {
                        return error.InvalidConfiguration;
                    }
                }

                if (ct.upstream_credential != null and ct.upstream_credential_file != null) {
                    return error.InvalidConfiguration;
                }
                var up_secret_owned: ?[]u8 = null;
                defer if (up_secret_owned) |us| {
                    std.crypto.secureZero(u8, us);
                    a.free(us);
                };
                var up_secret: ?[]const u8 = ct.upstream_credential;
                if (up_secret == null and ct.upstream_credential_file != null) {
                    up_secret_owned = try readSecretFile(a, io, ct.upstream_credential_file.?);
                    up_secret = up_secret_owned.?;
                }

                var bound_client: ?*sdk.Client = null;
                if (up_secret) |usec| {
                    var uchash: [32]u8 = undefined;
                    Sha256.hash(usec, &uchash, .{});
                    for (extra_clients.items) |existing| {
                        const same_cli = if (existing.expected_client) |ec_name|
                            (ct.upstream_expected_client != null and std.mem.eql(u8, ec_name, ct.upstream_expected_client.?))
                        else
                            (ct.upstream_expected_client == null);
                        if (same_cli and std.crypto.timing_safe.eql([32]u8, existing.cred_hash, uchash)) {
                            bound_client = existing.client;
                            break;
                        }
                    }
                    if (bound_client == null) {
                        try extra_clients.ensureUnusedCapacity(a, 1);
                        const new_cli = try sdk.Client.create(a, io, try makeClientOpts(
                            sdk_endpoints,
                            trust_z,
                            usec,
                            expected_domain,
                            ct.upstream_expected_client,
                            heap_bytes,
                            active_calls,
                            connections,
                            frame_bytes,
                            workers,
                            input_limit_bytes,
                            response_bytes,
                            deadline_ns,
                        ));
                        extra_clients.appendAssumeCapacity(.{
                            .cred_hash = uchash,
                            .expected_client = ct.upstream_expected_client,
                            .client = new_cli,
                        });
                        try new_cli.awaitReady();
                        bound_client = new_cli;
                    }
                    if (ct.upstream_credential) |raw_uc| std.crypto.secureZero(u8, @constCast(raw_uc));
                }

                try cli_bindings.append(a, .{
                    .client_id = ct.client_id,
                    .token_sha256 = tok_hash,
                    .permissions = ct.permissions,
                    .kinds = ct.kinds,
                    .rate_limit_rps = ct.rate_limit_rps,
                    .rate_limit_burst = ct.rate_limit_burst,
                    .upstream_client = bound_client,
                });
            }
        }
    }

    // Wipe plaintext `c.credential` inside `parsed_cfg` arena now that all SDK clients are created.
    if (parsed_cfg) |pc| {
        if (pc.value.credential) |raw_c| std.crypto.secureZero(u8, @constCast(raw_c));
    }

    cors_cfg.allow_origins = cors_origins_list.items;
    const tls_opts: ?gw.server.TlsOptions = if (tls_cert_z) |cz| .{
        .certificate_file = cz,
        .private_key_file = tls_key_z.?,
        .certificate_bytes = tls_certificate_bytes,
    } else null;

    gateway = try gw.Gateway.create(a, io, bind_addr, client, .{
        .worker_threads = workers,
        .max_connections = max_connections,
        .max_body_bytes = max_body_bytes,
        .io_timeout_ns = io_timeout_ns,
        .keep_alive_timeout_ns = keep_alive_timeout_ns,
        .max_requests_per_conn = max_requests_per_conn,
        .min_compress_bytes = min_compress_bytes,
        .tls = tls_opts,
        .cors = cors_cfg,
        .auth = .{ .tokens = cli_bindings.items },
        .require_auth = require_auth,
        .session_secret = session_secret,
        .rate_limit = .{ .rps = rate_limit_rps, .burst = rate_limit_burst },
        .access_log_path = access_log_path,
        .domain = expected_domain,
        .enable_playground = enable_playground,
        .console_dir = console_dir,
        .cluster_metrics_addr = cluster_metrics_addr,
        .cluster_metrics_host = cluster_metrics_host,
    });

    var sig_fds: [2]std.posix.fd_t = .{ -1, -1 };
    if (std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, &sig_fds) != 0) return error.SignalSocketFailed;
    defer {
        stop_fd.store(-1, .seq_cst);
        _ = std.c.close(sig_fds[0]);
        _ = std.c.close(sig_fds[1]);
    }
    {
        const flags = std.c.fcntl(sig_fds[1], std.c.F.GETFL);
        if (flags >= 0) {
            _ = std.c.fcntl(sig_fds[1], std.c.F.SETFL, flags | @as(c_int, @bitCast(std.c.O{ .NONBLOCK = true })));
        }
    }
    sig_pending.store(0, .seq_cst);
    stop_fd.store(sig_fds[1], .seq_cst);
    const act = std.posix.Sigaction{ .handler = .{ .handler = handleSignal }, .mask = std.posix.sigemptyset(), .flags = 0 };
    var old_int: std.posix.Sigaction = undefined;
    var old_term: std.posix.Sigaction = undefined;
    var old_hup: std.posix.Sigaction = undefined;
    std.posix.sigaction(.INT, &act, &old_int);
    std.posix.sigaction(.TERM, &act, &old_term);
    std.posix.sigaction(.HUP, &act, &old_hup);
    defer {
        std.posix.sigaction(.INT, &old_int, null);
        std.posix.sigaction(.TERM, &old_term, null);
        std.posix.sigaction(.HUP, &old_hup, null);
    }

    var out_buf: [512]u8 = undefined;
    var stdout_w = std.Io.File.stdout().writer(io, &out_buf);
    try stdout_w.interface.print("ready {s}={f}\n", .{
        if (gateway.?.isTls()) "https" else "http",
        gateway.?.address(),
    });
    try stdout_w.interface.flush();

    var b: [1]u8 = undefined;
    while (true) {
        const n = std.c.read(sig_fds[0], &b, 1);
        if (n == 1) {
            const flags = sig_pending.swap(0, .acq_rel);
            if (flags & sig_reload_bit != 0) {
                gateway.?.reopenAccessLog() catch |err| {
                    std.log.warn("burnish-http SIGHUP access log reopen failed err={s}", .{@errorName(err)});
                };
            }
            if (flags & sig_stop_bit != 0) break;
            continue;
        }
        if (n == 0) break;
        if (std.posix.errno(n) != .INTR) break;
    }
}
