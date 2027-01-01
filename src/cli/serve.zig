//! Foreground product host backed exclusively by unified Multi-Raft `ClusterNode`.
//! Configuration owns deployment/resource inputs; `ClusterNode` owns execution.
const std = @import("std");

/// Executable facts, shared by the CLI and native evaluation embedding.
pub fn writeBuildInfo(out: *std.Io.Writer) !void {
    const builtin = @import("builtin");
    const build_info = @import("build_info");
    try std.json.Stringify.value(.{ .version = build_info.version, .optimize = @tagName(builtin.mode), .zig_version = builtin.zig_version_string, .arch = @tagName(builtin.target.cpu.arch) }, .{}, out);
    try out.writeByte('\n');
}

const cluster = @import("../product/cluster/cluster_node.zig");
const cluster_client = @import("../product/cluster/cluster_client.zig");
const peer_rpc = @import("../product/cluster/peer_rpc.zig");
const gw_config = @import("../product/gateway/configuration.zig");
const ingress_mod = @import("../product/gateway/ingress.zig");
const http_gw = @import("../http_gateway/root.zig");
const sdk = @import("../client.zig");
const envs = @import("../runtime/environment.zig");
const model = @import("wimble_kernel").model.schema;
const Provider = @import("wimble_kernel").analysis.analyzer.Provider;
pub const query_providers = @import("../product/query/providers.zig");
const plugin_loader = @import("../product/query/plugin_loader.zig");
const tokenizer_plugin = @import("../product/analysis/tokenizer_plugin.zig");
pub const yaml_config = @import("yaml_config.zig");

pub const IdentityConfig = struct {
    domain: [16]u8 = @splat(1),
    node: u64 = 1,
};

pub const JournalConfig = struct {
    identity: IdentityConfig = .{},
    voters: ?[]const u64 = null,
    wal_segment_bytes: u64 = 64 * 1024 * 1024,
    wal_disk_bytes: u64 = 0,
    artifact_disk_bytes: u64 = 0,
};

const ReadFilesConfig = struct { disk: u64 = 0 };
const ReadRuntimeConfig = struct { files: ReadFilesConfig = .{} };
const ReadConfig = struct { runtime: ReadRuntimeConfig = .{} };

pub const PeerConfig = struct {
    node_id: u64,
    address: ?std.Io.net.IpAddress = null,
    host: ?[]const u8 = null,
    port: u16 = 0,
    server_name: ?[]const u8 = null,
};

const SourceConfig = struct {
    scope: u64,
    node: u64 = 1,
    kind: []const u8,
    range: struct { first: u64, last: u64 } = .{ .first = 0, .last = std.math.maxInt(u64) },
    voters: ?[]const u64 = null,
    fields: []const model.FieldDef,
    analyzers: []const model.AnalyzerDefinition = &.{},
    references: []const @import("../product/source/schema.zig").Reference = &.{},
    default_ttl_ms: u64 = 0,
    endpoint: ?@import("../protocol/client/routing.zig").Endpoint = null,
};

pub const HostLimitsConfig = struct {
    memory_bytes: u64,
    disk_bytes: u64,
    outside_memory_bytes: u64 = 0,
    outside_disk_bytes: u64 = 0,
};

pub const HostProcessConfig = struct {
    domain: ?[16]u8 = null,
    node: u64,
    accounted_memory_bytes: u64,
    disk_bytes: u64,
    heap_bytes: u64 = 0,
    data_heap_bytes: u64 = 0,
    control_heap_bytes: u64 = 0,
    native_heap_bytes: u64 = 0,
    cpu_workers: usize = 0,
};

pub const HostResourcesConfig = struct {
    limits: HostLimitsConfig,
    processes: []const HostProcessConfig,
};

pub const ProcessResources = struct {
    domain: [16]u8,
    node: u64,
    accounted_memory_bytes: u64,
    disk_bytes: u64,
    heap_bytes: u64,
    data_heap_bytes: u64,
    control_heap_bytes: u64,
    native_heap_bytes: u64,
    cpu_workers: usize,
};

pub const HostAdmissionSummary = struct {
    limits: HostLimitsConfig,
    process_count: usize,
    total_memory_bytes: u64,
    total_disk_bytes: u64,
    remaining_memory_bytes: u64,
    remaining_disk_bytes: u64,
};

pub const Config = struct {
    directory: []const u8,
    journal: JournalConfig = .{},
    peer_listen: ?std.Io.net.IpAddress = null,
    peers: []const PeerConfig = &.{},
    peer_tls: ?peer_rpc.TlsConfig = null,
    sources: []const SourceConfig = &.{},
    credentials: []const gw_config.Credential = &.{},
    ingress: ingress_mod.Plan,
    shutdown_ns: u64 = 5 * std.time.ns_per_s,
    cpu_workers: usize = 4,
    data_heap_bytes: usize = 512 * 1024 * 1024,
    control_heap_bytes: usize = 128 * 1024 * 1024,
    native_heap_bytes: usize = 512 * 1024 * 1024,
    body_part_bytes: u64 = 64 * 1024 * 1024,
    checkpoint_wal_bytes: u64 = 512 * 1024 * 1024,
    /// Optional explicit node disk limit in bytes (takes precedence over
    /// `journal.wal_disk_bytes + journal.artifact_disk_bytes + read.runtime.files.disk`;
    /// defaults to 4 GiB when neither is specified).
    disk_limit_bytes: ?u64 = null,
    /// Disk usage percentage (`1..99`) that triggers `.warning` and proactive WAL/body reclaim.
    disk_warn_percent: u8 = @import("../product/cluster/disk_guard.zig").default_warn_percent,
    /// Disk usage percentage (`disk_warn_percent+1..100`) that enters read-only `.flood_stage`.
    disk_flood_percent: u8 = @import("../product/cluster/disk_guard.zig").default_flood_percent,
    read: ?ReadConfig = null,
    /// Optional physical-host envelope checked strictly on startup and `--admission-plan`.
    host_resources: ?HostResourcesConfig = null,
    /// Optional read-only operational HTTP listener (`GET /metrics` & `GET /healthz`).
    /// Encoded as Zig's `std.Io.net.IpAddress` tagged-union JSON object, e.g.
    /// `{"ip4":{"bytes":[127,0,0,1],"port":9100}}` (matching `ingress.listen` / `peer_listen`).
    metrics_bind: ?std.Io.net.IpAddress = null,
    /// Optional in-process HTTP/1.1 REST/JSON listener bound directly to the local `ClusterNode`
    /// (zero loopback TLS proxy hop; standalone `burnish-http` remains fully supported).
    http_listen: ?std.Io.net.IpAddress = null,
    http_workers: usize = 8,
    http_require_auth: bool = false,
    http_console_dir: ?[]const u8 = null,
    /// Optional trusted native C ABI query plugins (`.so` / `.dylib`) exposing
    /// custom `similarity.provider` and/or `ranking/model.Provider` implementations.
    plugins: []const []const u8 = &.{},
    /// Optional trusted native C ABI external tokenizer plugins (`.so` / `.dylib`)
    /// conforming to `include/wimble_tokenizer_plugin.h`.
    tokenizer_plugins: []const []const u8 = &.{},
    /// Optional built-in pure-Zig GBDT reranker models (LightGBM / XGBoost JSON).
    gbdt_models: []const plugin_loader.GbdtSpec = &.{},
    /// Optional path to a dedicated append-only `0o600` JSONL security audit log.
    audit_log_path: ?[]const u8 = null,
    /// Optional path to a dedicated append-only `0o600` JSONL structured & slow-request observability log.
    obs_log_path: ?[]const u8 = null,
    /// Slow query logging threshold in milliseconds (`0` = disabled unless `slow_query_us != 0`).
    slow_query_ms: u64 = 0,
    /// Slow write/ingest logging threshold in milliseconds (`0` = disabled unless `slow_write_us != 0`).
    slow_write_ms: u64 = 0,
    /// Optional microsecond-granularity slow query threshold (takes precedence over `slow_query_ms`).
    slow_query_us: u64 = 0,
    /// Optional microsecond-granularity slow write threshold (takes precedence over `slow_write_ms`).
    slow_write_us: u64 = 0,
    /// Whether slow-request logs mask query literals, vector payloads, and entity keys (`true` by default).
    slow_log_redact_sensitive: bool = true,
    /// Optional path to a `0o600` file containing a 256-bit master Key-Encryption-Key
    /// (either raw 32 bytes or 64-character hex) for `BRKEY001` / `BRKEYS01` DEK wrapping across
    /// encrypted `BRBCK001` backups (`ZS-295`) and storage at-rest (`ZS-297`).
    encryption_key_file: ?[]const u8 = null,
    /// AEAD cipher algorithm for Encryption-at-Rest (`"xchacha20-poly1305"` default or `"aes-256-gcm"`).
    encryption_cipher: []const u8 = "xchacha20-poly1305",
    /// Bootstrap initial `admin` (`superadmin`) IAM user in `Meta-Raft` when user table is empty (`ZS-330`).
    security_enabled: bool = false,
};

pub const default_disk_limit_bytes: u64 = 4 * 1024 * 1024 * 1024;

pub fn effectiveDiskLimitBytes(config: Config) u64 {
    if (config.disk_limit_bytes) |dl| {
        if (dl != 0) return dl;
    }
    const declared_disk = config.journal.wal_disk_bytes +| config.journal.artifact_disk_bytes +| (if (config.read) |rc| rc.runtime.files.disk else 0);
    return if (declared_disk != 0) declared_disk else default_disk_limit_bytes;
}

pub fn computeProcessResources(config: Config) ProcessResources {
    const total_heap: u64 = @as(u64, config.data_heap_bytes) +| @as(u64, config.control_heap_bytes) +| @as(u64, config.native_heap_bytes);
    return .{
        .domain = config.journal.identity.domain,
        .node = config.journal.identity.node,
        .accounted_memory_bytes = total_heap,
        .disk_bytes = effectiveDiskLimitBytes(config),
        .heap_bytes = total_heap,
        .data_heap_bytes = config.data_heap_bytes,
        .control_heap_bytes = config.control_heap_bytes,
        .native_heap_bytes = config.native_heap_bytes,
        .cpu_workers = config.cpu_workers,
    };
}

pub fn validateConfig(config: Config) !?HostAdmissionSummary {
    const disk_guard = @import("../product/cluster/disk_guard.zig");
    try (disk_guard.Config{
        .limit_bytes = effectiveDiskLimitBytes(config),
        .warn_percent = config.disk_warn_percent,
        .flood_percent = config.disk_flood_percent,
    }).validate();
    if (config.cpu_workers == 0) return error.InvalidConfiguration;
    if (config.http_listen != null and (config.http_workers == 0 or config.http_workers > 64)) return error.InvalidConfiguration;
    if (config.data_heap_bytes == 0 or config.control_heap_bytes == 0 or config.native_heap_bytes == 0) {
        return error.InvalidConfiguration;
    }
    if (config.encryption_key_file) |kp| {
        if (kp.len == 0) return error.InvalidEncryptionKeyFile;
    }
    _ = try @import("../product/storage/at_rest_cipher.zig").parseAlgorithmName(config.encryption_cipher);
    for (config.peers) |p| {
        if (p.node_id == config.journal.identity.node) continue;
        try (peer_rpc.PeerEndpoint{
            .node_id = p.node_id,
            .address = p.address,
            .host = p.host,
            .port = p.port,
            .server_name = p.server_name,
        }).validate();
    }
    const hr = config.host_resources orelse return null;
    return try validateHostResources(hr, computeProcessResources(config));
}

pub fn validateHostResources(hr: HostResourcesConfig, self_res: ProcessResources) !HostAdmissionSummary {
    const limits = hr.limits;
    if (limits.memory_bytes == 0 or limits.disk_bytes == 0) return error.InvalidHostResources;
    if (hr.processes.len == 0) return error.InvalidHostResources;
    if (limits.outside_memory_bytes > limits.memory_bytes or limits.outside_disk_bytes > limits.disk_bytes) {
        return error.HostResourcesExceeded;
    }

    var total_mem: u64 = limits.outside_memory_bytes;
    var total_disk: u64 = limits.outside_disk_bytes;
    var found_self = false;

    for (hr.processes, 0..) |p, idx| {
        if (p.accounted_memory_bytes == 0 or p.disk_bytes == 0) return error.InvalidHostResources;
        // Reject duplicate `(domain, node)` entries in the host process inventory.
        for (hr.processes[0..idx]) |prev| {
            const same_node = prev.node == p.node;
            const same_domain = if (prev.domain != null and p.domain != null)
                std.mem.eql(u8, &prev.domain.?, &p.domain.?)
            else
                true;
            if (same_node and same_domain) return error.DuplicateHostProcess;
        }
        total_mem = std.math.add(u64, total_mem, p.accounted_memory_bytes) catch return error.HostResourcesExceeded;
        total_disk = std.math.add(u64, total_disk, p.disk_bytes) catch return error.HostResourcesExceeded;

        const domain_ok = if (p.domain) |d| std.mem.eql(u8, &d, &self_res.domain) else true;
        if (p.node == self_res.node and domain_ok) {
            if (found_self) return error.DuplicateHostProcess;
            // Operators must never understate this process's computed resource envelope
            // to bypass host limits (`docs/RUN.md`).
            if (p.accounted_memory_bytes < self_res.accounted_memory_bytes or p.disk_bytes < self_res.disk_bytes) {
                return error.HostProcessUnderstated;
            }
            found_self = true;
        }
    }

    if (!found_self) return error.HostProcessMissing;
    if (total_mem > limits.memory_bytes or total_disk > limits.disk_bytes) {
        return error.HostResourcesExceeded;
    }
    return .{
        .limits = limits,
        .process_count = hr.processes.len,
        .total_memory_bytes = total_mem,
        .total_disk_bytes = total_disk,
        .remaining_memory_bytes = limits.memory_bytes - total_mem,
        .remaining_disk_bytes = limits.disk_bytes - total_disk,
    };
}

fn reloadConfigFromFile(
    a: std.mem.Allocator,
    io: std.Io,
    config_path: ?[]const u8,
    node: *cluster.ClusterNode,
    reload_file_lock: *std.Io.Mutex,
    trigger: cluster.ReloadTrigger,
    principal: ?[]const u8,
) !cluster.ReloadReport {
    // Serialize the entire config-read -> prepare -> commit pipeline across
    // `SIGHUP` (`SignalStop.wait`) and `POST /admin/reload` (`ReloadHookCtx.invoke`)
    // so concurrent triggers can never interleave stale config snapshots (`ZS-302`).
    reload_file_lock.lockUncancelable(io);
    defer reload_file_lock.unlock(io);

    const read_and_parse = struct {
        fn load(alloc: std.mem.Allocator, io_: std.Io, path_opt: ?[]const u8) !yaml_config.LoadedConfig {
            var loaded = try yaml_config.loadFromFileAndEnv(alloc, io_, path_opt, yaml_config.EnvLookup.processEnv());
            errdefer loaded.deinit();
            _ = try validateConfig(loaded.value);
            return loaded;
        }
    }.load;

    var loaded = read_and_parse(a, io, config_path) catch |err| {
        std.log.warn("serve security reload failed to load config path={s} err={s}", .{ config_path orelse "<env>", @errorName(err) });
        node.audit.record(.{
            .event = .security_reload,
            .outcome = .failed,
            .principal = principal,
            .trigger = @tagName(trigger),
            .detail = @errorName(err),
        });
        return err;
    };
    defer loaded.deinit();
    const cfg = loaded.value;
    const effective_peer_tls: peer_rpc.TlsConfig = cfg.peer_tls orelse .{
        .certificate = cfg.ingress.certificate,
        .private_key = cfg.ingress.private_key,
        .ca_certificate = cfg.ingress.certificate,
        .certificate_bytes = cfg.ingress.certificate_bytes,
    };
    return node.reloadSecurity(.{
        .trigger = trigger,
        .principal = principal,
        .credentials = cfg.credentials,
        .ingress_tls = .{
            .certificate = cfg.ingress.certificate,
            .private_key = cfg.ingress.private_key,
            .certificate_bytes = cfg.ingress.certificate_bytes,
        },
        .peer_tls = effective_peer_tls,
        .update_audit_log_path = true,
        .audit_log_path = cfg.audit_log_path,
        .update_obs_log = true,
        .obs_log_path = cfg.obs_log_path,
        .obs_policy = .{
            .slow_query_ms = cfg.slow_query_ms,
            .slow_write_ms = cfg.slow_write_ms,
            .slow_query_us = cfg.slow_query_us,
            .slow_write_us = cfg.slow_write_us,
            .redact_sensitive = cfg.slow_log_redact_sensitive,
        },
    });
}

const ReloadHookCtx = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    config_path: ?[]const u8,
    reload_file_lock: *std.Io.Mutex,

    fn invoke(ptr: *anyopaque, node: *cluster.ClusterNode, principal: []const u8) anyerror!cluster.ReloadReport {
        const self: *@This() = @ptrCast(@alignCast(ptr));
        return reloadConfigFromFile(self.allocator, self.io, self.config_path, node, self.reload_file_lock, .admin_api, principal);
    }
};

pub fn run(a: std.mem.Allocator, io: std.Io, args: []const []const u8, providers: []const Provider, out: *std.Io.Writer, diagnostics_file: std.Io.File) !void {
    return runWithProviders(a, io, args, providers, .{}, out, diagnostics_file);
}

const BuiltShardSpecs = struct {
    allocator: std.mem.Allocator,
    schemas: []model.Schema,
    specs: []cluster.ShardSpec,

    fn deinit(self: *BuiltShardSpecs) void {
        for (self.schemas) |*schema| schema.deinit();
        self.allocator.free(self.schemas);
        self.allocator.free(self.specs);
        self.* = undefined;
    }
};

fn buildShardSpecs(
    a: std.mem.Allocator,
    sources: []const SourceConfig,
    default_voter: []const u64,
    effective_providers: []const Provider,
) !BuiltShardSpecs {
    const schemas = try a.alloc(model.Schema, sources.len);
    errdefer a.free(schemas);
    var made: usize = 0;
    errdefer for (schemas[0..made]) |*schema| schema.deinit();

    const specs = try a.alloc(cluster.ShardSpec, sources.len);
    errdefer a.free(specs);

    for (sources, schemas, specs) |source, *schema, *target| {
        schema.* = model.Schema.init(a);
        made += 1;
        for (effective_providers) |provider| try schema.registerProvider(provider);
        for (source.analyzers) |analyzer| try schema.registerAnalyzer(analyzer);
        for (source.fields) |field| _ = try schema.addField(field);
        target.* = .{
            .shard_id = source.scope,
            .kind = source.kind,
            .range_first = source.range.first,
            .range_last = source.range.last,
            .voters = source.voters orelse default_voter,
            .schema = schema,
            .references = source.references,
            .default_ttl_ms = source.default_ttl_ms,
            .endpoint = source.endpoint,
        };
    }
    return .{ .allocator = a, .schemas = schemas, .specs = specs };
}

fn loadConfiguredKek(io: std.Io, config: Config) !?[32]u8 {
    const at_rest_cipher = @import("../product/storage/at_rest_cipher.zig");
    const env_kek_raw: ?[]const u8 = if (comptime @import("builtin").os.tag != .windows) blk_env: {
        if (std.c.getenv("BURNISH_ENCRYPTION_KEY")) |env_ptr| {
            const s = std.mem.span(env_ptr);
            if (s.len != 0) break :blk_env s;
        }
        break :blk_env null;
    } else null;
    return at_rest_cipher.loadKekFromFileOrEnv(io, config.encryption_key_file, env_kek_raw);
}

pub fn runWithProviders(a: std.mem.Allocator, io: std.Io, args: []const []const u8, providers: []const Provider, query_bindings: query_providers.Bindings, out: *std.Io.Writer, diagnostics_file: std.Io.File) !void {
    var config_path: ?[]const u8 = null;
    var env_only = false;
    var want_diagnostics = false;
    var want_admission_plan = false;
    var cli_key_file: ?[]const u8 = null;
    var cli_cipher_name: ?[]const u8 = null;
    var cli_http_listen_set = false;
    var cli_http_listen: ?std.Io.net.IpAddress = null;
    var cli_http_workers: ?usize = null;
    var cli_http_console_dir_set = false;
    var cli_http_console_dir: ?[]const u8 = null;
    var cli_http_require_auth = false;
    {
        var ai: usize = 0;
        while (ai < args.len) : (ai += 1) {
            const arg = args[ai];
            if (std.mem.eql(u8, arg, "--diagnostics")) {
                want_diagnostics = true;
            } else if (std.mem.eql(u8, arg, "--admission-plan")) {
                want_admission_plan = true;
            } else if (std.mem.eql(u8, arg, "--env")) {
                env_only = true;
            } else if (std.mem.eql(u8, arg, "--config")) {
                if (ai + 1 >= args.len or config_path != null) return error.Usage;
                ai += 1;
                config_path = args[ai];
            } else if (std.mem.eql(u8, arg, "--encryption-key-file")) {
                if (ai + 1 >= args.len) return error.Usage;
                ai += 1;
                cli_key_file = args[ai];
            } else if (std.mem.eql(u8, arg, "--encryption-cipher")) {
                if (ai + 1 >= args.len) return error.Usage;
                ai += 1;
                cli_cipher_name = args[ai];
            } else if (std.mem.eql(u8, arg, "--http-listen")) {
                if (ai + 1 >= args.len) return error.Usage;
                ai += 1;
                cli_http_listen_set = true;
                cli_http_listen = if (std.ascii.eqlIgnoreCase(args[ai], "none") or std.ascii.eqlIgnoreCase(args[ai], "off"))
                    null
                else
                    yaml_config.parseBindAddress(args[ai]) catch return error.Usage;
            } else if (std.mem.eql(u8, arg, "--http-workers")) {
                if (ai + 1 >= args.len) return error.Usage;
                ai += 1;
                const w = std.fmt.parseInt(usize, args[ai], 10) catch return error.Usage;
                if (w == 0) return error.Usage;
                cli_http_workers = w;
            } else if (std.mem.eql(u8, arg, "--console-dir")) {
                if (ai + 1 >= args.len) return error.Usage;
                ai += 1;
                cli_http_console_dir_set = true;
                cli_http_console_dir = if (std.ascii.eqlIgnoreCase(args[ai], "none") or std.ascii.eqlIgnoreCase(args[ai], "off"))
                    null
                else
                    args[ai];
            } else if (std.mem.eql(u8, arg, "--http-require-auth")) {
                cli_http_require_auth = true;
            } else if (!std.mem.startsWith(u8, arg, "-") and config_path == null) {
                config_path = arg;
            } else {
                return error.Usage;
            }
        }
        if (want_diagnostics and want_admission_plan) return error.Usage;
        if (env_only and config_path != null) return error.Usage;
    }

    const env_lookup = yaml_config.EnvLookup.processEnv();
    if (!env_only and config_path == null) {
        if (env_lookup.lookup("BURNISH_CONFIG")) |p| {
            const t = std.mem.trim(u8, p, " \t\r\n");
            if (t.len != 0) config_path = t;
        }
    }
    if (!env_only and config_path == null) return error.Usage;

    var loaded = try yaml_config.loadFromFileAndEnv(a, io, config_path, env_lookup);
    defer loaded.deinit();
    var config = loaded.value;
    if (cli_key_file) |kf| config.encryption_key_file = kf;
    if (cli_cipher_name) |cn| config.encryption_cipher = cn;
    if (cli_http_listen_set) config.http_listen = cli_http_listen;
    if (cli_http_workers) |hw| config.http_workers = hw;
    if (cli_http_console_dir_set) config.http_console_dir = cli_http_console_dir;
    if (cli_http_require_auth) config.http_require_auth = true;

    const proc_res = computeProcessResources(config);
    const host_summary = try validateConfig(config);
    if (want_admission_plan) {
        try std.json.Stringify.value(.{
            .architecture = "unified_multiraft_hlc",
            .observation = .{
                .required_heap_bytes = 0,
                .snapshot_backing_bytes = 0,
            },
            .resources = proc_res,
            .host = host_summary,
        }, .{}, out);
        try out.writeByte('\n');
        return;
    }

    // Load external tokenizer C ABI plugins BEFORE constructing `built_shards` and `node`
    // so LIFO `defer` teardown runs `node.destroy()` -> `built_shards.deinit()` -> `tok_plugins.deinit()`.
    var tok_plugins = try tokenizer_plugin.TokenizerPluginSet.load(a, providers, config.tokenizer_plugins);
    defer tok_plugins.deinit();
    const effective_providers = tok_plugins.slice();

    const default_voter = [_]u64{config.journal.identity.node};
    const meta_voters = config.journal.voters orelse &default_voter;

    var built_shards = try buildShardSpecs(a, config.sources, &default_voter, effective_providers);
    defer built_shards.deinit();
    const shard_specs = built_shards.specs;

    const peers = try a.alloc(peer_rpc.PeerEndpoint, config.peers.len);
    defer a.free(peers);
    for (config.peers, peers) |p, *dst| {
        dst.* = .{
            .node_id = p.node_id,
            .address = p.address,
            .host = p.host,
            .port = p.port,
            .server_name = p.server_name,
        };
    }

    const peer_listen = config.peer_listen orelse try std.Io.net.IpAddress.parse("127.0.0.1", 0);

    var directory = try std.Io.Dir.cwd().createDirPathOpen(io, config.directory, .{});
    defer directory.close(io);
    const environment = try envs.Environment.create(a, io, null);
    defer environment.destroy() catch unreachable;
    @import("../runtime/observation/clock.zig").init();

    var provider_bundle = try plugin_loader.ProviderBundle.load(a, io, query_bindings, config.plugins, config.gbdt_models);
    defer provider_bundle.deinit();

    var signals: SignalStop = undefined;
    try signals.init();
    defer signals.deinit();

    var reload_file_lock: std.Io.Mutex = .init;
    var reload_ctx = ReloadHookCtx{
        .allocator = a,
        .io = io,
        .config_path = config_path,
        .reload_file_lock = &reload_file_lock,
    };

    const at_rest_cipher = @import("../product/storage/at_rest_cipher.zig");
    const chosen_cipher = try at_rest_cipher.parseAlgorithmName(config.encryption_cipher);
    var loaded_kek: ?[32]u8 = try loadConfiguredKek(io, config);
    defer if (loaded_kek) |*k| std.crypto.secureZero(u8, k);

    const node = try cluster.ClusterNode.create(environment, directory, .{
        .domain = config.journal.identity.domain,
        .node_id = config.journal.identity.node,
        .peer_listen = peer_listen,
        .peers = peers,
        .meta_voters = meta_voters,
        .shards = shard_specs,
        .credentials = config.credentials,
        .ingress = config.ingress,
        .shutdown_ns = config.shutdown_ns,
        .cpu_workers = config.cpu_workers,
        .data_heap_bytes = config.data_heap_bytes,
        .control_heap_bytes = config.control_heap_bytes,
        .native_heap_bytes = config.native_heap_bytes,
        .wal_segment_bytes = config.journal.wal_segment_bytes,
        .body_part_bytes = config.body_part_bytes,
        .checkpoint_wal_bytes = config.checkpoint_wal_bytes,
        .disk_limit_bytes = proc_res.disk_bytes,
        .disk_warn_percent = config.disk_warn_percent,
        .disk_flood_percent = config.disk_flood_percent,
        .providers = effective_providers,
        .query_bindings = provider_bundle.bindings(),
        .peer_tls = config.peer_tls,
        .metrics_bind = config.metrics_bind,
        .audit_log_path = config.audit_log_path,
        .obs_log_path = config.obs_log_path,
        .slow_query_ms = config.slow_query_ms,
        .slow_write_ms = config.slow_write_ms,
        .slow_query_us = config.slow_query_us,
        .slow_write_us = config.slow_write_us,
        .slow_log_redact_sensitive = config.slow_log_redact_sensitive,
        .encryption_kek = loaded_kek,
        .encryption_cipher = chosen_cipher,
        .admin_reload_hook = .{ .context = &reload_ctx, .reload = ReloadHookCtx.invoke },
    });
    defer node.destroy();

    var diag_lock: std.Io.Mutex = .init;
    try signals.start(a, io, config_path, node, &reload_file_lock, if (want_diagnostics) diagnostics_file else null, &diag_lock);
    defer signals.join();

    try node.awaitReady(30 * std.time.ns_per_s);

    const env_admin_pw: ?[]const u8 = if (env_lookup.lookup("BURNISH_ADMIN_PASSWORD")) |raw_pw| blk_pw: {
        const trimmed = std.mem.trim(u8, raw_pw, " \t\r\n");
        break :blk_pw if (trimmed.len != 0) trimmed else null;
    } else null;
    if (config.security_enabled or env_admin_pw != null) {
        var gen_pw: [24]u8 = undefined;
        defer std.crypto.secureZero(u8, &gen_pw);
        const created = try node.bootstrapInitialAdmin(env_admin_pw, if (env_admin_pw == null) &gen_pw else null);
        if (created and env_admin_pw == null) {
            var err_buf: [256]u8 = undefined;
            defer std.crypto.secureZero(u8, &err_buf);
            var err_w = std.Io.File.stderr().writer(io, &err_buf);
            try err_w.interface.print("[burnish] Initial superadmin credentials (shown once): username=admin password={s}\n", .{gen_pw});
            try err_w.interface.flush();
        }
    }

    const force_require_auth = config.http_require_auth or config.security_enabled or env_admin_pw != null;
    var direct_bridge = DirectHttpBridge{ .node = node, .force_require_auth = force_require_auth };
    var direct_client: ?*sdk.Client = null;
    defer if (direct_client) |dc| {
        dc.close();
        dc.join() catch |err| std.log.err("burnish serve direct_client join failed: {s}", .{@errorName(err)});
        dc.destroy() catch |err| std.log.err("burnish serve direct_client destroy failed (in-flight leak): {s}", .{@errorName(err)});
    };
    var inproc_http: ?*http_gw.Gateway = null;
    defer if (inproc_http) |gw| gw.destroy();

    if (config.http_listen) |http_bind| {
        direct_client = try sdk.Client.createLocal(a, io, direct_bridge.transport(config.ingress.input_bytes, config.ingress.response_bytes));
        inproc_http = try http_gw.Gateway.create(a, io, http_bind, direct_client.?, .{
            .worker_threads = @max(config.http_workers, 1),
            .max_body_bytes = config.ingress.input_bytes,
            .auth = .{ .live = direct_bridge.liveAuth() },
            .require_auth = force_require_auth,
            .domain = config.journal.identity.domain,
            .console_dir = config.http_console_dir,
            .cluster_metrics_addr = node.metricsAddress(),
        });
    }

    try out.print("ready node={d} native={f}", .{ config.journal.identity.node, node.clientAddress() });
    if (inproc_http) |gw| try out.print(" http={f}", .{gw.address()});
    if (node.metricsAddress()) |maddr| try out.print(" metrics={f}", .{maddr});
    try out.writeByte('\n');
    try out.flush();

    node.closed.waitUncancelable(io);
    signals.join();

    if (want_diagnostics) {
        diag_lock.lockUncancelable(io);
        defer diag_lock.unlock(io);
        var diag_buf: [16 * 1024]u8 = undefined;
        var diag_writer = std.Io.File.Writer.init(diagnostics_file, io, &diag_buf);
        @import("serve_metrics.zig").write(node, &diag_writer.interface) catch {};
        diag_writer.interface.flush() catch {};
    }
    if (node.failure) |err| return err;
}

/// Offline / live-cluster break-glass recovery CLI (`ZS-330`):
///   burnish admin-reset-password <burnish.yaml|config.json|--env> [--username admin] (--password <pw> | --password-file <path>)
pub fn runAdminResetPassword(a: std.mem.Allocator, io: std.Io, args: []const []const u8, providers: []const Provider, out: *std.Io.Writer) !void {
    var config_path: ?[]const u8 = null;
    var env_only = false;
    var username: []const u8 = "admin";
    var password_arg: ?[]const u8 = null;
    var password_file: ?[]const u8 = null;

    var ai: usize = 0;
    while (ai < args.len) : (ai += 1) {
        const arg = args[ai];
        if (std.mem.eql(u8, arg, "--env")) {
            env_only = true;
        } else if (std.mem.eql(u8, arg, "--config")) {
            if (ai + 1 >= args.len or config_path != null) return error.Usage;
            ai += 1;
            config_path = args[ai];
        } else if (std.mem.eql(u8, arg, "--username")) {
            if (ai + 1 >= args.len) return error.Usage;
            ai += 1;
            username = args[ai];
        } else if (std.mem.eql(u8, arg, "--password")) {
            if (ai + 1 >= args.len) return error.Usage;
            ai += 1;
            password_arg = args[ai];
        } else if (std.mem.eql(u8, arg, "--password-file")) {
            if (ai + 1 >= args.len) return error.Usage;
            ai += 1;
            password_file = args[ai];
        } else if (!std.mem.startsWith(u8, arg, "-") and config_path == null) {
            config_path = arg;
        } else {
            return error.Usage;
        }
    }
    if (env_only and config_path != null) return error.Usage;
    if ((password_arg != null) == (password_file != null)) return error.Usage;

    const env_lookup = yaml_config.EnvLookup.processEnv();
    if (!env_only and config_path == null) {
        if (env_lookup.lookup("BURNISH_CONFIG")) |p| {
            const t = std.mem.trim(u8, p, " \t\r\n");
            if (t.len != 0) config_path = t;
        }
    }
    if (!env_only and config_path == null) return error.Usage;

    var pw_owned: ?[]u8 = null;
    defer if (pw_owned) |buf| {
        std.crypto.secureZero(u8, buf);
        a.free(buf);
    };
    const new_password: []const u8 = if (password_arg) |p| p else blk_pf: {
        const loaded = sdk.readSecretFile(a, io, password_file.?, 4096) catch |err| switch (err) {
            error.SecretFileTooLarge, error.SecretFileEmpty, error.SecretFileChanged => return error.InvalidIamRequest,
            else => return err,
        };
        pw_owned = loaded;
        break :blk_pf loaded;
    };

    var loaded = try yaml_config.loadFromFileAndEnv(a, io, config_path, env_lookup);
    defer loaded.deinit();
    var config = loaded.value;
    // Bind ingress on ephemeral loopback port so break-glass reset never collides with a port or exposes traffic.
    config.ingress.listen = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    config.metrics_bind = null;
    config.http_listen = null;

    const proc_res = computeProcessResources(config);
    _ = try validateConfig(config);

    var tok_plugins = try tokenizer_plugin.TokenizerPluginSet.load(a, providers, config.tokenizer_plugins);
    defer tok_plugins.deinit();
    const effective_providers = tok_plugins.slice();

    const default_voter = [_]u64{config.journal.identity.node};
    const meta_voters = config.journal.voters orelse &default_voter;
    var built_shards = try buildShardSpecs(a, config.sources, &default_voter, effective_providers);
    defer built_shards.deinit();

    const peers = try a.alloc(peer_rpc.PeerEndpoint, config.peers.len);
    defer a.free(peers);
    for (config.peers, peers) |p, *dst| {
        dst.* = .{ .node_id = p.node_id, .address = p.address, .host = p.host, .port = p.port, .server_name = p.server_name };
    }
    const peer_listen = config.peer_listen orelse try std.Io.net.IpAddress.parse("127.0.0.1", 0);

    var directory = try std.Io.Dir.cwd().createDirPathOpen(io, config.directory, .{});
    defer directory.close(io);
    const environment = try envs.Environment.create(a, io, null);
    defer environment.destroy() catch unreachable;
    @import("../runtime/observation/clock.zig").init();

    const at_rest_cipher = @import("../product/storage/at_rest_cipher.zig");
    const chosen_cipher = try at_rest_cipher.parseAlgorithmName(config.encryption_cipher);
    var loaded_kek: ?[32]u8 = try loadConfiguredKek(io, config);
    defer if (loaded_kek) |*k| std.crypto.secureZero(u8, k);

    const node = try cluster.ClusterNode.create(environment, directory, .{
        .domain = config.journal.identity.domain,
        .node_id = config.journal.identity.node,
        .peer_listen = peer_listen,
        .peers = peers,
        .meta_voters = meta_voters,
        .shards = built_shards.specs,
        .credentials = config.credentials,
        .ingress = config.ingress,
        .shutdown_ns = config.shutdown_ns,
        .cpu_workers = config.cpu_workers,
        .data_heap_bytes = config.data_heap_bytes,
        .control_heap_bytes = config.control_heap_bytes,
        .native_heap_bytes = config.native_heap_bytes,
        .wal_segment_bytes = config.journal.wal_segment_bytes,
        .body_part_bytes = config.body_part_bytes,
        .checkpoint_wal_bytes = config.checkpoint_wal_bytes,
        .disk_limit_bytes = proc_res.disk_bytes,
        .disk_warn_percent = config.disk_warn_percent,
        .disk_flood_percent = config.disk_flood_percent,
        .providers = effective_providers,
        .peer_tls = config.peer_tls,
        .encryption_kek = loaded_kek,
        .encryption_cipher = chosen_cipher,
    });
    defer node.destroy();

    try node.awaitReady(30 * std.time.ns_per_s);
    try node.forceResetAdminPassword(username, new_password);
    try std.json.Stringify.value(.{ .reset = true, .username = username }, .{}, out);
    try out.writeByte('\n');
}

pub const DirectHttpBridge = struct {
    node: *cluster.ClusterNode,
    force_require_auth: bool = false,

    pub fn liveAuth(self: *DirectHttpBridge) http_gw.security.LiveAuthProvider {
        return .{
            .context = self,
            .is_required = isAuthRequired,
            .authenticate_bearer = authenticateBearer,
        };
    }

    pub fn transport(self: *DirectHttpBridge, input_limit: usize, response_limit: usize) sdk.LocalTransport {
        return .{
            .context = self,
            .domain = self.node.domain,
            .call_capacity = @max(self.node.plan.ingress.call_budget, 64),
            .default_input_limit = input_limit,
            .default_response_bytes = response_limit,
            .call_fn = invoke,
            .ready_fn = isReady,
        };
    }

    fn isAuthRequired(ctx: *anyopaque) bool {
        const self: *DirectHttpBridge = @ptrCast(@alignCast(ctx));
        if (self.force_require_auth) return true;
        var av = self.node.gw_configuration.retainAuthView();
        defer av.release();
        return av.cred.credentials.len != 0 or av.iam.users.count() != 0 or av.iam.api_keys.len != 0;
    }

    fn authenticateBearer(
        ctx: *anyopaque,
        a: std.mem.Allocator,
        bearer: []const u8,
        default_client: *sdk.Client,
    ) ?http_gw.security.Principal {
        const self: *DirectHttpBridge = @ptrCast(@alignCast(ctx));
        var av = self.node.gw_configuration.retainAuthView();
        defer av.release();
        if (av.cred.credentials.len == 0) return null;
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(bearer, &digest, .{});
        const p = gw_config.lookupByDigest(av.cred.credentials, digest) orelse return null;
        const client_id = a.dupe(u8, p.client) catch return null;
        var kinds_copy: ?[]const []const u8 = null;
        if (p.kinds) |ks| {
            const arr = a.alloc([]const u8, ks.len) catch return null;
            for (ks, arr) |k, *dst| dst.* = a.dupe(u8, k) catch return null;
            kinds_copy = arr;
        }
        return .{
            .client_id = client_id,
            .permissions = .{
                .read = p.permissions.read,
                .write = p.permissions.write,
                .admin = p.permissions.admin,
            },
            .kinds = kinds_copy,
            .upstream_client = default_client,
            .shared_upstream = false,
            .authenticated_token = true,
            .credential_sha256 = digest,
        };
    }

    fn isReady(ctx: *anyopaque) bool {
        const self: *DirectHttpBridge = @ptrCast(@alignCast(ctx));
        return self.node.isReady();
    }

    fn invoke(
        ctx: *anyopaque,
        req: *sdk.Request,
        opts: sdk.CallOptions,
        out_env: *envs.Environment,
        cancelled: *std.atomic.Value(bool),
    ) anyerror!*sdk.Result {
        const self: *DirectHttpBridge = @ptrCast(@alignCast(ctx));
        const method = req.descriptor().method;
        const caller: cluster_client.DirectCaller = if (opts.act_as) |*aa|
            .{ .iam_act_as = aa.slice() }
        else if (opts.credential_sha256) |digest|
            .{ .static_token_sha256 = digest }
        else if (method == .iam_authenticate)
            .iam_authenticate_probe
        else
            .open_anonymous;
        var reply = cluster_client.executeDirectCall(
            self.node,
            method,
            req.bytes(),
            req.descriptor().identity,
            caller,
            self.force_require_auth,
            opts.observation,
            opts.deadline_ns,
            opts.response_bytes,
            cancelled,
        );
        defer reply.deinit();
        if (reply.encoded) |enc| {
            var body_opt: ?sdk.ResultBody = null;
            if (enc.body) |b| {
                const duped = try out_env.allocator.dupe(u8, b);
                body_opt = .{ .memory = duped, .used = duped.len };
            }
            return sdk.Result.createTakeBody(out_env, req.descriptor(), self.node.domain, enc.terminal, &body_opt);
        }
        var end_buf: [128]u8 = undefined;
        var ew = sdk.protocol.bytes.Writer{ .bytes = &end_buf };
        try (sdk.protocol.negotiation.End{
            .status = reply.error_status,
            .code = reply.error_code,
        }).write(&ew);
        var no_body: ?sdk.ResultBody = null;
        return sdk.Result.createTakeBody(out_env, req.descriptor(), self.node.domain, end_buf[0..ew.offset], &no_body);
    }
};

const SignalStop = struct {
    var output = std.atomic.Value(std.posix.fd_t).init(-1);
    var pending = std.atomic.Value(u8).init(0);
    const stop_bit = 1;
    const measure_bit = 2;
    const exit_bit = 4;
    const reload_bit = 8;
    fds: [2]std.posix.fd_t,
    old_int: std.posix.Sigaction,
    old_term: std.posix.Sigaction,
    old_usr1: std.posix.Sigaction,
    old_hup: std.posix.Sigaction,
    thread: ?std.Thread = null,
    allocator: std.mem.Allocator = undefined,
    io: std.Io = undefined,
    config_path: ?[]const u8 = null,
    node: *cluster.ClusterNode = undefined,
    reload_file_lock: *std.Io.Mutex = undefined,
    diag_file: ?std.Io.File = null,
    diag_lock: ?*std.Io.Mutex = null,

    fn handle(sig: std.posix.SIG) callconv(.c) void {
        const saved = std.c._errno().*;
        const fd = output.load(.monotonic);
        if (fd >= 0) {
            const bit: u8 = switch (sig) {
                .USR1 => measure_bit,
                .HUP => reload_bit,
                else => stop_bit,
            };
            _ = pending.fetchOr(bit, .monotonic);
            _ = std.c.write(fd, "w", 1);
        }
        std.c._errno().* = saved;
    }

    fn init(self: *SignalStop) !void {
        if (std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, &self.fds) != 0) return error.SignalSocketFailed;
        errdefer {
            _ = std.c.close(self.fds[0]);
            _ = std.c.close(self.fds[1]);
        }
        try @import("../net/socket.zig").nonblocking(self.fds[1]);
        self.thread = null;
        pending.store(0, .monotonic);
        const action = std.posix.Sigaction{ .handler = .{ .handler = handle }, .mask = std.posix.sigemptyset(), .flags = 0 };
        if (output.cmpxchgStrong(-1, self.fds[1], .seq_cst, .seq_cst) != null) return error.SignalOwnerExists;
        std.posix.sigaction(.INT, &action, &self.old_int);
        std.posix.sigaction(.TERM, &action, &self.old_term);
        std.posix.sigaction(.USR1, &action, &self.old_usr1);
        std.posix.sigaction(.HUP, &action, &self.old_hup);
    }

    fn start(self: *SignalStop, a: std.mem.Allocator, io: std.Io, config_path: ?[]const u8, node: *cluster.ClusterNode, reload_file_lock: *std.Io.Mutex, diag_file: ?std.Io.File, diag_lock: *std.Io.Mutex) !void {
        self.allocator = a;
        self.io = io;
        self.config_path = config_path;
        self.node = node;
        self.reload_file_lock = reload_file_lock;
        self.diag_file = diag_file;
        self.diag_lock = diag_lock;
        self.thread = try std.Thread.spawn(.{}, wait, .{self});
    }

    fn wait(self: *SignalStop) void {
        var byte: [1]u8 = undefined;
        while (true) {
            const n = std.c.read(self.fds[0], &byte, 1);
            if (n == 1) {
                const flags = pending.swap(0, .acq_rel);
                if (flags & reload_bit != 0) {
                    _ = reloadConfigFromFile(self.allocator, self.io, self.config_path, self.node, self.reload_file_lock, .sighup, null) catch |err| {
                        std.log.warn("serve SIGHUP reload failed err={s}", .{@errorName(err)});
                    };
                }
                if (flags & measure_bit != 0) {
                    if (self.diag_file) |df| {
                        if (self.diag_lock) |dl| dl.lockUncancelable(self.node.io);
                        defer if (self.diag_lock) |dl| dl.unlock(self.node.io);
                        var dbuf: [16 * 1024]u8 = undefined;
                        var dw = std.Io.File.Writer.init(df, self.node.io, &dbuf);
                        @import("serve_metrics.zig").write(self.node, &dw.interface) catch {};
                        dw.interface.flush() catch {};
                    }
                }
                if (flags & stop_bit != 0) self.node.stop();
                if (flags & (stop_bit | exit_bit) != 0) return;
                continue;
            }
            if (n == 0 or std.posix.errno(n) != .INTR) return;
        }
    }

    fn join(self: *SignalStop) void {
        if (self.thread) |thread| {
            _ = pending.fetchOr(exit_bit, .monotonic);
            _ = std.c.write(self.fds[1], "x", 1);
            thread.join();
            self.thread = null;
        }
    }

    fn deinit(self: *SignalStop) void {
        self.join();
        std.posix.sigaction(.INT, &self.old_int, null);
        std.posix.sigaction(.TERM, &self.old_term, null);
        std.posix.sigaction(.USR1, &self.old_usr1, null);
        std.posix.sigaction(.HUP, &self.old_hup, null);
        output.store(-1, .seq_cst);
        _ = std.c.close(self.fds[0]);
        _ = std.c.close(self.fds[1]);
    }
};

test "METRICS-1 serve.Config parses optional metrics_bind JSON (present and omitted)" {
    const a = std.testing.allocator;
    const base_json =
        \\{
        \\  "directory": "/tmp/zs",
        \\  "sources": [],
        \\  "credentials": [],
        \\  "ingress": {
        \\    "listen": {"ip4": {"bytes": [127, 0, 0, 1], "port": 9000}},
        \\    "certificate": "cert.pem",
        \\    "private_key": "key.pem",
        \\    "connections": 4,
        \\    "call_budget": 4,
        \\    "frame_bytes": 4096,
        \\    "input_bytes": 65536,
        \\    "response_bytes": 65536,
        \\    "handshake_ns": 1000000000,
        \\    "drain_ns": 1000000000,
        \\    "certificate_bytes": 65536
        \\  }
        \\}
    ;
    const parseTestConfig = struct {
        fn run(alloc: std.mem.Allocator, raw: []const u8) !std.json.Parsed(Config) {
            return std.json.parseFromSlice(Config, alloc, raw, .{ .ignore_unknown_fields = false, .allocate = .alloc_always });
        }
    }.run;
    const p1 = try parseTestConfig(a, base_json);
    defer p1.deinit();
    try std.testing.expect(p1.value.metrics_bind == null);

    const with_metrics_json =
        \\{
        \\  "directory": "/tmp/zs",
        \\  "sources": [],
        \\  "credentials": [],
        \\  "metrics_bind": {"ip4": {"bytes": [127, 0, 0, 1], "port": 9100}},
        \\  "ingress": {
        \\    "listen": {"ip4": {"bytes": [127, 0, 0, 1], "port": 9000}},
        \\    "certificate": "cert.pem",
        \\    "private_key": "key.pem",
        \\    "connections": 4,
        \\    "call_budget": 4,
        \\    "frame_bytes": 4096,
        \\    "input_bytes": 65536,
        \\    "response_bytes": 65536,
        \\    "handshake_ns": 1000000000,
        \\    "drain_ns": 1000000000,
        \\    "certificate_bytes": 65536
        \\  }
        \\}
    ;
    const p2 = try parseTestConfig(a, with_metrics_json);
    defer p2.deinit();
    try std.testing.expect(p2.value.metrics_bind != null);
    try std.testing.expectEqual(@as(u16, 9100), p2.value.metrics_bind.?.getPort());

    const with_rbac_json =
        \\{
        \\  "directory": "/tmp/zs",
        \\  "sources": [],
        \\  "audit_log_path": "/tmp/zs/audit.jsonl",
        \\  "credentials": [
        \\    {
        \\      "client": "search-only",
        \\      "permissions": {"read": true},
        \\      "token_sha256": [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32],
        \\      "kinds": ["article"]
        \\    }
        \\  ],
        \\  "ingress": {
        \\    "listen": {"ip4": {"bytes": [127, 0, 0, 1], "port": 9000}},
        \\    "certificate": "cert.pem",
        \\    "private_key": "key.pem",
        \\    "connections": 4,
        \\    "call_budget": 4,
        \\    "frame_bytes": 4096,
        \\    "input_bytes": 65536,
        \\    "response_bytes": 65536,
        \\    "handshake_ns": 1000000000,
        \\    "drain_ns": 1000000000,
        \\    "certificate_bytes": 65536
        \\  }
        \\}
    ;
    const p3 = try parseTestConfig(a, with_rbac_json);
    defer p3.deinit();
    try std.testing.expectEqualStrings("/tmp/zs/audit.jsonl", p3.value.audit_log_path.?);
    try std.testing.expectEqual(@as(usize, 1), p3.value.credentials.len);
    const perms = try p3.value.credentials[0].effectivePermissions();
    try std.testing.expect(perms.read);
    try std.testing.expect(!perms.write);
    try std.testing.expect(!perms.admin);
}

test "GA-DISK-1 serve.Config enforces strict JSON schema, disk watermarks, and host_resources validation" {
    const a = std.testing.allocator;
    const parseTestConfig = struct {
        fn run(alloc: std.mem.Allocator, raw: []const u8) !std.json.Parsed(Config) {
            return std.json.parseFromSlice(Config, alloc, raw, .{ .ignore_unknown_fields = false, .allocate = .alloc_always });
        }
    }.run;

    // 1. Misspelled / unknown field is strictly rejected!
    const typo_json =
        \\{
        \\  "directory": "/tmp/zs",
        \\  "disk_lmit_bytes": 1048576,
        \\  "sources": [],
        \\  "credentials": [],
        \\  "ingress": {
        \\    "listen": {"ip4": {"bytes": [127, 0, 0, 1], "port": 9000}},
        \\    "certificate": "cert.pem",
        \\    "private_key": "key.pem",
        \\    "connections": 4,
        \\    "call_budget": 4,
        \\    "frame_bytes": 4096,
        \\    "input_bytes": 65536,
        \\    "response_bytes": 65536,
        \\    "handshake_ns": 1000000000,
        \\    "drain_ns": 1000000000,
        \\    "certificate_bytes": 65536
        \\  }
        \\}
    ;
    try std.testing.expectError(error.UnknownField, parseTestConfig(a, typo_json));

    // 2. Invalid watermark ordering (`warn >= flood`) is rejected.
    const bad_wm_json =
        \\{
        \\  "directory": "/tmp/zs",
        \\  "disk_warn_percent": 95,
        \\  "disk_flood_percent": 90,
        \\  "sources": [],
        \\  "credentials": [],
        \\  "ingress": {
        \\    "listen": {"ip4": {"bytes": [127, 0, 0, 1], "port": 9000}},
        \\    "certificate": "cert.pem",
        \\    "private_key": "key.pem",
        \\    "connections": 4,
        \\    "call_budget": 4,
        \\    "frame_bytes": 4096,
        \\    "input_bytes": 65536,
        \\    "response_bytes": 65536,
        \\    "handshake_ns": 1000000000,
        \\    "drain_ns": 1000000000,
        \\    "certificate_bytes": 65536
        \\  }
        \\}
    ;
    const p_wm = try parseTestConfig(a, bad_wm_json);
    defer p_wm.deinit();
    try std.testing.expectError(error.InvalidDiskWatermark, validateConfig(p_wm.value));

    // 3. Valid host_resources passes and returns accurate HostAdmissionSummary.
    const good_hr_json =
        \\{
        \\  "directory": "/tmp/zs",
        \\  "journal": { "identity": { "domain": [3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3], "node": 19 } },
        \\  "data_heap_bytes": 67108864,
        \\  "control_heap_bytes": 67108864,
        \\  "native_heap_bytes": 134217728,
        \\  "disk_limit_bytes": 268435456,
        \\  "sources": [],
        \\  "credentials": [],
        \\  "ingress": {
        \\    "listen": {"ip4": {"bytes": [127, 0, 0, 1], "port": 9000}},
        \\    "certificate": "cert.pem",
        \\    "private_key": "key.pem",
        \\    "connections": 4,
        \\    "call_budget": 4,
        \\    "frame_bytes": 4096,
        \\    "input_bytes": 65536,
        \\    "response_bytes": 65536,
        \\    "handshake_ns": 1000000000,
        \\    "drain_ns": 1000000000,
        \\    "certificate_bytes": 65536
        \\  },
        \\  "host_resources": {
        \\    "limits": {
        \\      "memory_bytes": 1073741824,
        \\      "disk_bytes": 1073741824,
        \\      "outside_memory_bytes": 134217728,
        \\      "outside_disk_bytes": 268435456
        \\    },
        \\    "processes": [
        \\      {
        \\        "domain": [3,3,3,3,3,3,3,3,3,3,3,3,3,3,3,3],
        \\        "node": 19,
        \\        "accounted_memory_bytes": 268435456,
        \\        "disk_bytes": 268435456
        \\      }
        \\    ]
        \\  }
        \\}
    ;
    const p_good = try parseTestConfig(a, good_hr_json);
    defer p_good.deinit();
    const summary = (try validateConfig(p_good.value)).?;
    try std.testing.expectEqual(@as(usize, 1), summary.process_count);
    try std.testing.expectEqual(@as(u64, 402_653_184), summary.total_memory_bytes);
    try std.testing.expectEqual(@as(u64, 536_870_912), summary.total_disk_bytes);

    // 4. Host memory/disk exceeded is rejected.
    var over_cfg = p_good.value;
    var over_hr = over_cfg.host_resources.?;
    over_hr.limits.memory_bytes = 256 * 1024 * 1024;
    over_cfg.host_resources = over_hr;
    try std.testing.expectError(error.HostResourcesExceeded, validateConfig(over_cfg));

    // 5. Understated self process accounting is rejected.
    var under_cfg = p_good.value;
    const under_procs = [_]HostProcessConfig{.{
        .domain = @splat(3),
        .node = 19,
        .accounted_memory_bytes = 1024, // understated vs 256 MiB
        .disk_bytes = 268_435_456,
    }};
    var under_hr = under_cfg.host_resources.?;
    under_hr.processes = &under_procs;
    under_cfg.host_resources = under_hr;
    try std.testing.expectError(error.HostProcessUnderstated, validateConfig(under_cfg));

    // 6. Missing self process is rejected.
    var missing_cfg = p_good.value;
    const other_procs = [_]HostProcessConfig{.{
        .domain = @splat(3),
        .node = 99,
        .accounted_memory_bytes = 268_435_456,
        .disk_bytes = 268_435_456,
    }};
    var missing_hr = missing_cfg.host_resources.?;
    missing_hr.processes = &other_procs;
    missing_cfg.host_resources = missing_hr;
    try std.testing.expectError(error.HostProcessMissing, validateConfig(missing_cfg));
}

test "ZS-350 in-process direct HTTP serves healthz, collection, doc put, vector search, and clean teardown" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const dir_path = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(dir_path);
    const audit_path = try std.fmt.allocPrint(a, "{s}/audit.jsonl", .{dir_path});
    defer a.free(audit_path);

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch {};
    const domain: [16]u8 = @splat(42);
    const node = try cluster.ClusterNode.create(root_env, tmp.dir, .{
        .node_id = 1,
        .domain = domain,
        .peer_listen = try std.Io.net.IpAddress.parse("127.0.0.1", 0),
        .meta_voters = &.{1},
        .shards = &.{},
        .credentials = &.{},
        .ingress = .{
            .listen = try std.Io.net.IpAddress.parse("127.0.0.1", 0),
            .certificate = "testdata/client-tls/localhost.pem",
            .private_key = "testdata/client-tls/localhost-key.pem",
            .connections = 4,
            .call_budget = 8,
            .frame_bytes = 64 * 1024,
            .input_bytes = 1024 * 1024,
            .response_bytes = 1024 * 1024,
            .handshake_ns = 5 * std.time.ns_per_s,
            .drain_ns = 2 * std.time.ns_per_s,
            .certificate_bytes = 64 * 1024,
        },
        .cpu_workers = 2,
        .data_heap_bytes = 32 * 1024 * 1024,
        .control_heap_bytes = 24 * 1024 * 1024,
        .native_heap_bytes = 32 * 1024 * 1024,
        .wal_segment_bytes = 4 * 1024 * 1024,
        .checkpoint_wal_bytes = 4 * 1024 * 1024,
        .audit_log_path = audit_path,
    });
    defer {
        node.stop();
        node.closed.waitUncancelable(io);
        node.destroy();
    }
    try node.awaitReady(15 * std.time.ns_per_s);

    var bridge = DirectHttpBridge{ .node = node };
    const dc = try sdk.Client.createLocal(a, io, bridge.transport(1024 * 1024, 1024 * 1024));
    defer {
        dc.close();
        dc.join() catch {};
        dc.destroy() catch {};
    }
    const gw = try http_gw.Gateway.create(a, io, try std.Io.net.IpAddress.parse("127.0.0.1", 0), dc, .{
        .worker_threads = 2,
        .auth = .{ .live = bridge.liveAuth() },
        .domain = domain,
    });
    defer gw.destroy();

    const httpReqWithHeaders = struct {
        fn send(alloc: std.mem.Allocator, io_: std.Io, addr: std.Io.net.IpAddress, method: []const u8, path: []const u8, extra_hdrs: []const u8, body: []const u8) ![]u8 {
            const stream = try addr.connect(io_, .{ .mode = .stream });
            defer stream.close(io_);
            var wbuf: [4096]u8 = undefined;
            var sw = stream.writer(io_, &wbuf);
            if (body.len != 0) {
                try sw.interface.print("{s} {s} HTTP/1.1\r\nHost: localhost\r\n{s}Content-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{ method, path, extra_hdrs, body.len, body });
            } else {
                try sw.interface.print("{s} {s} HTTP/1.1\r\nHost: localhost\r\n{s}Connection: close\r\n\r\n", .{ method, path, extra_hdrs });
            }
            try sw.interface.flush();
            var rbuf: [4096]u8 = undefined;
            var sr = stream.reader(io_, &rbuf);
            var out: std.ArrayList(u8) = .empty;
            errdefer out.deinit(alloc);
            var chunk: [2048]u8 = undefined;
            while (true) {
                const n = sr.interface.readSliceShort(&chunk) catch break;
                if (n == 0) break;
                try out.appendSlice(alloc, chunk[0..n]);
            }
            return out.toOwnedSlice(alloc);
        }
    }.send;
    const httpReq = struct {
        fn send(alloc: std.mem.Allocator, io_: std.Io, addr: std.Io.net.IpAddress, method: []const u8, path: []const u8, body: []const u8) ![]u8 {
            return httpReqWithHeaders(alloc, io_, addr, method, path, "", body);
        }
    }.send;

    const r_health = try httpReq(a, io, gw.address(), "GET", "/healthz", "");
    defer a.free(r_health);
    try std.testing.expect(std.mem.indexOf(u8, r_health, "200 OK") != null);

    const r_ready_ok = try httpReq(a, io, gw.address(), "GET", "/readyz", "");
    defer a.free(r_ready_ok);
    try std.testing.expect(std.mem.indexOf(u8, r_ready_ok, "200 OK") != null);

    const r_col = try httpReq(a, io, gw.address(), "PUT", "/v1/collections/items",
        \\{"shards":1,"fields":[{"name":"title","type":"text"},{"name":"emb","type":"vector","dimensions":4,"metric":"cosine","vector_index":{"algorithm":"hnsw","hnsw":{"m":4,"ef_construction":16}}}]}
    );
    defer a.free(r_col);
    try std.testing.expect(std.mem.indexOf(u8, r_col, "201 Created") != null or std.mem.indexOf(u8, r_col, "200 OK") != null);

    const r_put = try httpReq(a, io, gw.address(), "PUT", "/v1/entities/items/k1",
        \\{"fields":{"title":"hello direct","emb":[1,0,0,0]}}
    );
    defer a.free(r_put);
    try std.testing.expect(std.mem.indexOf(u8, r_put, "200 OK") != null);

    // Verify POST /v1/bulk works end-to-end via `Client.submit` in direct mode!
    const r_bulk = try httpReq(a, io, gw.address(), "POST", "/v1/bulk",
        \\{"items":[{"op":"put","kind":"items","key":"k2","fields":{"title":"bulk direct","emb":[0,1,0,0]}},{"op":"put","kind":"items","key":"k3","fields":{"title":"bulk direct 2","emb":[0,0,1,0]}}]}
    );
    defer a.free(r_bulk);
    try std.testing.expect(std.mem.indexOf(u8, r_bulk, "200 OK") != null);
    try std.testing.expect(std.mem.indexOf(u8, r_bulk, "\"succeeded\":2") != null);
    try std.testing.expect(std.mem.indexOf(u8, r_bulk, "\"complete\":true") != null);

    // ZS-352 streaming JSON edge cases: `"items"` before `"default_kind"`, duplicate keys,
    // unknown top-level keys after `"items"`, and streaming `/v1/ingest/append`.
    const r_bulk_order = try httpReq(a, io, gw.address(), "POST", "/v1/bulk",
        \\{"items":[{"op":"put","key":"k4","fields":{"title":"items before default_kind","emb":[0,0,0,1]}},{"op":"put","key":"k5","fields":{"title":"items before default_kind 2","emb":[0.5,0.5,0,0]}}],"default_kind":"items"}
    );
    defer a.free(r_bulk_order);
    try std.testing.expect(std.mem.indexOf(u8, r_bulk_order, "200 OK") != null);
    try std.testing.expect(std.mem.indexOf(u8, r_bulk_order, "\"succeeded\":2") != null);

    const r_bulk_unk = try httpReq(a, io, gw.address(), "POST", "/v1/bulk",
        \\{"items":[{"op":"put","kind":"items","key":"kx","fields":{"title":"x","emb":[1,0,0,0]}}],"bogus":1}
    );
    defer a.free(r_bulk_unk);
    try std.testing.expect(std.mem.indexOf(u8, r_bulk_unk, "400 ") != null);
    try std.testing.expect(std.mem.indexOf(u8, r_bulk_unk, "unknown_field") != null);

    const r_bulk_dup = try httpReq(a, io, gw.address(), "POST", "/v1/bulk",
        \\{"items":[{"op":"put","kind":"items","key":"kd","fields":{"title":"a","title":"b"}}]}
    );
    defer a.free(r_bulk_dup);
    try std.testing.expect(std.mem.indexOf(u8, r_bulk_dup, "400 ") != null);
    try std.testing.expect(std.mem.indexOf(u8, r_bulk_dup, "duplicate_field") != null);

    const r_ib = try httpReq(a, io, gw.address(), "POST", "/v1/ingest/begin",
        \\{"id":"0102030405060708090a0b0c0d0e0f10","kinds":["items"]}
    );
    defer a.free(r_ib);
    try std.testing.expect(std.mem.indexOf(u8, r_ib, "200 OK") != null);

    const r_ia_dup = try httpReq(a, io, gw.address(), "POST", "/v1/ingest/append",
        \\{"id":"0102030405060708090a0b0c0d0e0f10","id":"0102030405060708090a0b0c0d0e0f10","epoch":1,"page":0,"first":0,"items":[]}
    );
    defer a.free(r_ia_dup);
    try std.testing.expect(std.mem.indexOf(u8, r_ia_dup, "400 ") != null);
    try std.testing.expect(std.mem.indexOf(u8, r_ia_dup, "duplicate_field") != null);

    const r_ia_unk = try httpReq(a, io, gw.address(), "POST", "/v1/ingest/append",
        \\{"items":[{"op":"put","kind":"items","key":"k6","fields":{"title":"x","emb":[1,0,0,0]}}],"id":"0102030405060708090a0b0c0d0e0f10","epoch":1,"page":0,"first":0,"extra":true}
    );
    defer a.free(r_ia_unk);
    try std.testing.expect(std.mem.indexOf(u8, r_ia_unk, "400 ") != null);
    try std.testing.expect(std.mem.indexOf(u8, r_ia_unk, "unknown_field") != null);

    const r_ia_ok = try httpReq(a, io, gw.address(), "POST", "/v1/ingest/append",
        \\{"items":[{"op":"put","key":"k6","fields":{"title":"streamed append","emb":[0.1,0.2,0.3,0.4]}}],"default_kind":"items","first":0,"page":0,"epoch":1,"id":"0102030405060708090a0b0c0d0e0f10"}
    );
    defer a.free(r_ia_ok);
    try std.testing.expect(std.mem.indexOf(u8, r_ia_ok, "200 OK") != null);
    try std.testing.expect(std.mem.indexOf(u8, r_ia_ok, "\"decision\":\"accepted\"") != null);

    const r_ic = try httpReq(a, io, gw.address(), "POST", "/v1/ingest/cancel",
        \\{"id":"0102030405060708090a0b0c0d0e0f10","epoch":1}
    );
    defer a.free(r_ic);
    try std.testing.expect(std.mem.indexOf(u8, r_ic, "200 OK") != null);

    const r_search = try httpReq(a, io, gw.address(), "POST", "/v1/search",
        \\{"kinds":["items"],"mode":"fresh","retrieve":{"vector":{"field":"emb","nearest":{"dense":[0,1,0,0]},"nav":{"mode":"exact"}}},"limit":5}
    );
    defer a.free(r_search);
    try std.testing.expect(std.mem.indexOf(u8, r_search, "200 OK") != null);
    try std.testing.expect(std.mem.indexOf(u8, r_search, "\"k2\"") != null);

    // ZS-508: HTTP JSON collection with MUVERA multi_dense + opt-in plaintext on_disk vector paging
    const r_mv_col = try httpReq(a, io, gw.address(), "PUT", "/v1/collections/colbert_docs",
        \\{"shards":1,"fields":[{"name":"title","type":"text"},{"name":"colbert","type":"vector","vector_kind":"multi_dense","dimensions":4,"metric":"cosine","vector_index":{"algorithm":"muvera","quantization":"scalar8","on_disk":true,"hnsw":{"m":4,"ef_construction":16},"muvera":{"num_repetitions":2,"simhash_projections":2,"projection_dimensions":4}}}]}
    );
    defer a.free(r_mv_col);
    try std.testing.expect(std.mem.indexOf(u8, r_mv_col, "201 Created") != null or std.mem.indexOf(u8, r_mv_col, "200 OK") != null);

    const r_mv_p1 = try httpReq(a, io, gw.address(), "PUT", "/v1/entities/colbert_docs/m1",
        \\{"fields":{"title":"muvera anchor","colbert":[[1,0,0,0],[0,0,1,0]]}}
    );
    defer a.free(r_mv_p1);
    try std.testing.expect(std.mem.indexOf(u8, r_mv_p1, "200 OK") != null);

    const r_mv_p2 = try httpReq(a, io, gw.address(), "PUT", "/v1/entities/colbert_docs/m2",
        \\{"fields":{"title":"muvera other","colbert":[[0,1,0,0],[0,0,0,1]]}}
    );
    defer a.free(r_mv_p2);
    try std.testing.expect(std.mem.indexOf(u8, r_mv_p2, "200 OK") != null);

    const r_mv_search = try httpReq(a, io, gw.address(), "POST", "/v1/search",
        \\{"kinds":["colbert_docs"],"mode":"fresh","retrieve":{"vector":{"field":"colbert","nearest":{"multi_dense":{"rows":2,"values":[1,0,0,0,0,0,1,0]}}}},"limit":2}
    );
    defer a.free(r_mv_search);
    try std.testing.expect(std.mem.indexOf(u8, r_mv_search, "200 OK") != null);
    const pos_m1 = std.mem.indexOf(u8, r_mv_search, "\"m1\"") orelse return error.TestUnexpectedResult;
    const pos_m2 = std.mem.indexOf(u8, r_mv_search, "\"m2\"") orelse return error.TestUnexpectedResult;
    try std.testing.expect(pos_m1 < pos_m2);

    const r_404 = try httpReq(a, io, gw.address(), "POST", "/v1/search",
        \\{"kinds":["no_such_kind"],"query":{"match_all":{}},"limit":5}
    );
    defer a.free(r_404);
    try std.testing.expect(std.mem.indexOf(u8, r_404, "404 ") != null or std.mem.indexOf(u8, r_404, "400 ") != null);

    // Verify `/readyz` flips to 503 immediately when `node.draining` / `node.stopping` is active.
    node.draining.store(true, .release);
    const r_ready_503 = try httpReq(a, io, gw.address(), "GET", "/readyz", "");
    defer a.free(r_ready_503);
    try std.testing.expect(std.mem.indexOf(u8, r_ready_503, "503 ") != null);
    node.draining.store(false, .release);

    // ZS-376: Live `reloadCredentials` on the SAME already-running `gw` (started open!) MUST
    // immediately enforce auth (401 without token), accept the new static token, record the real
    // principal (`"alice-admin"`, NEVER `"inproc-http"`) in the audit log, and revoke it immediately
    // on the next `reloadCredentials(&.{})` without restart.
    var alice_digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("alice-live-secret-1", &alice_digest, .{});
    _ = try node.reloadCredentials(&.{.{
        .client = "alice-admin",
        .management = true,
        .permissions = gw_config.Permissions.admin_all,
        .token_sha256 = alice_digest,
    }});
    const r_unauth_static = try httpReq(a, io, gw.address(), "POST", "/v1/search",
        \\{"kinds":["items"],"query":{"match_all":{}},"limit":5}
    );
    defer a.free(r_unauth_static);
    try std.testing.expect(std.mem.indexOf(u8, r_unauth_static, "401 ") != null);

    const r_alice_col = try httpReqWithHeaders(a, io, gw.address(), "PUT", "/v1/collections/audited", "Authorization: Bearer alice-live-secret-1\r\n",
        \\{"shards":1,"fields":[{"name":"title","type":"text"}]}
    );
    defer a.free(r_alice_col);
    try std.testing.expect(std.mem.indexOf(u8, r_alice_col, "201 Created") != null or std.mem.indexOf(u8, r_alice_col, "200 OK") != null);

    // Revoke Alice live -> immediate 401 on the exact same gateway & token!
    _ = try node.reloadCredentials(&.{});
    const r_alice_revoked = try httpReqWithHeaders(a, io, gw.address(), "POST", "/v1/search", "Authorization: Bearer alice-live-secret-1\r\n",
        \\{"kinds":["items"],"query":{"match_all":{}},"limit":5}
    );
    defer a.free(r_alice_revoked);
    try std.testing.expect(std.mem.indexOf(u8, r_alice_revoked, "401 ") != null);

    // Verify audit log recorded real principal `"alice-admin"` and NEVER `"inproc-http"`.
    const audit_raw = blk_aud: {
        const af = try std.Io.Dir.cwd().openFile(io, audit_path, .{});
        defer af.close(io);
        const alen: usize = @intCast(try af.length(io));
        const abuf = try a.alloc(u8, alen);
        errdefer a.free(abuf);
        _ = try af.readPositionalAll(io, abuf, 0);
        break :blk_aud abuf;
    };
    defer a.free(audit_raw);
    try std.testing.expect(std.mem.indexOf(u8, audit_raw, "\"alice-admin\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, audit_raw, "inproc-http") == null);

    // ZS-376: Online IAM activation (`bootstrapInitialAdmin`) on the SAME open `gw` MUST
    // immediately flip unauthenticated requests to 401 (no restart / no second gateway)
    // and accept `POST /v1/auth/login` via `.iam_authenticate_probe`.
    _ = try node.bootstrapInitialAdmin("DirectTestPass!2026", null);

    const r_unauth = try httpReq(a, io, gw.address(), "POST", "/v1/search",
        \\{"kinds":["items"],"query":{"match_all":{}},"limit":5}
    );
    defer a.free(r_unauth);
    try std.testing.expect(std.mem.indexOf(u8, r_unauth, "401 ") != null);

    const r_login = try httpReq(a, io, gw.address(), "POST", "/v1/auth/login",
        \\{"username":"admin","password":"DirectTestPass!2026"}
    );
    defer a.free(r_login);
    try std.testing.expect(std.mem.indexOf(u8, r_login, "200 OK") != null);
    try std.testing.expect(std.mem.indexOf(u8, r_login, "burnish_session=") != null);
}

test "ZS-376 sdk.Client.createLocal enforces call_capacity and cancels in-flight calls" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    const Stub = struct {
        entered: std.Io.Event = .unset,
        release: std.Io.Event = .unset,
        saw_cancel: std.atomic.Value(bool) = .init(false),
        io: std.Io,

        fn isReady(_: *anyopaque) bool {
            return true;
        }

        fn invoke(
            ctx: *anyopaque,
            req: *sdk.Request,
            _: sdk.CallOptions,
            out_env: *envs.Environment,
            cancelled: *std.atomic.Value(bool),
        ) anyerror!*sdk.Result {
            const st: *@This() = @ptrCast(@alignCast(ctx));
            st.entered.set(st.io);
            while (!cancelled.load(.acquire) and !st.release.isSet()) {
                st.release.waitTimeout(st.io, .{ .duration = .{ .raw = .fromMilliseconds(5), .clock = .awake } }) catch {};
            }
            if (cancelled.load(.acquire)) st.saw_cancel.store(true, .release);
            var end_buf: [64]u8 = undefined;
            var ew = sdk.protocol.bytes.Writer{ .bytes = &end_buf };
            try (sdk.protocol.negotiation.End{
                .status = .not_accepted,
                .code = if (cancelled.load(.acquire)) .cancelled else .ok,
            }).write(&ew);
            var no_body: ?sdk.ResultBody = null;
            return sdk.Result.createTakeBody(out_env, req.descriptor(), @splat(1), end_buf[0..ew.offset], &no_body);
        }
    };

    var stub = Stub{ .io = io };
    const client = try sdk.Client.createLocal(a, io, .{
        .context = &stub,
        .domain = @splat(1),
        .call_capacity = 1,
        .default_input_limit = 64 * 1024,
        .default_response_bytes = 64 * 1024,
        .call_fn = Stub.invoke,
        .ready_fn = Stub.isReady,
    });
    defer {
        client.close();
        client.join() catch {};
        client.destroy() catch {};
    }

    const WorkerCtx = struct {
        client: *sdk.Client,
        res: ?sdk.Completion = null,
        err: ?anyerror = null,
        fn run(ctx: *@This()) void {
            var req: ?*sdk.Request = sdk.Request.routes(ctx.client.environment(), null) catch |e| {
                ctx.err = e;
                return;
            };
            defer if (req) |r| r.release();
            ctx.res = ctx.client.callSyncCompletion(&req, ctx.client.defaultCallOptions()) catch |e| {
                ctx.err = e;
                return;
            };
        }
    };
    var wctx = WorkerCtx{ .client = client };
    const th = try std.Thread.spawn(.{}, WorkerCtx.run, .{&wctx});
    var joined = false;
    defer if (!joined) {
        stub.release.set(io);
        th.join();
    };

    try stub.entered.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } });

    // Second concurrent call exceeds `call_capacity = 1` -> `error.ActiveCallLimit`.
    var req2: ?*sdk.Request = try sdk.Request.routes(client.environment(), null);
    defer if (req2) |r| r.release();
    try std.testing.expectError(error.ActiveCallLimit, client.callSyncCompletion(&req2, client.defaultCallOptions()));

    // Closing the local client cancels the active in-flight call immediately.
    client.close();
    th.join();
    joined = true;
    try std.testing.expect(wctx.err == null);
    try std.testing.expect(stub.saw_cancel.load(.acquire));
    if (wctx.res) |comp| {
        if (comp == .result) comp.result.release();
    }

    // Verify `join()` waits for both `close()` AND in-flight `submit()` observer callbacks.
    const FastStub = struct {
        fn isReady(_: *anyopaque) bool {
            return true;
        }
        fn invoke(
            _: *anyopaque,
            req: *sdk.Request,
            _: sdk.CallOptions,
            out_env: *envs.Environment,
            _: *std.atomic.Value(bool),
        ) anyerror!*sdk.Result {
            var end_buf: [64]u8 = undefined;
            var ew = sdk.protocol.bytes.Writer{ .bytes = &end_buf };
            try (sdk.protocol.negotiation.End{ .status = .not_accepted, .code = .ok }).write(&ew);
            var no_body: ?sdk.ResultBody = null;
            return sdk.Result.createTakeBody(out_env, req.descriptor(), @splat(1), end_buf[0..ew.offset], &no_body);
        }
    };
    var dummy_ctx: u8 = 0;
    const c2 = try sdk.Client.createLocal(a, io, .{
        .context = &dummy_ctx,
        .domain = @splat(1),
        .call_capacity = 2,
        .default_input_limit = 64 * 1024,
        .default_response_bytes = 64 * 1024,
        .call_fn = FastStub.invoke,
        .ready_fn = FastStub.isReady,
    });
    defer {
        c2.close();
        c2.join() catch {};
        c2.destroy() catch {};
    }

    const ObsGate = struct {
        io: std.Io,
        entered_cb: std.Io.Event = .unset,
        release_cb: std.Io.Event = .unset,
        cb_finished: std.atomic.Value(bool) = .init(false),
        fn onCompleted(ctx: *anyopaque, comp: sdk.Completion) void {
            const g: *@This() = @ptrCast(@alignCast(ctx));
            if (comp == .result) comp.result.release();
            g.entered_cb.set(g.io);
            g.release_cb.waitUncancelable(g.io);
            g.cb_finished.store(true, .release);
        }
        fn onClosed(_: *anyopaque, _: sdk.Ticket) void {}
    };
    var gate = ObsGate{ .io = io };

    const SubmitWorker = struct {
        client: *sdk.Client,
        gate: *ObsGate,
        err: ?anyerror = null,
        fn run(ctx: *@This()) void {
            var r: ?*sdk.Request = sdk.Request.routes(ctx.client.environment(), null) catch |e| {
                ctx.err = e;
                return;
            };
            defer if (r) |req| req.release();
            _ = ctx.client.submit(&r, ctx.client.defaultCallOptions(), .{
                .context = ctx.gate,
                .completed = ObsGate.onCompleted,
                .closed = ObsGate.onClosed,
            }) catch |e| {
                ctx.err = e;
                return;
            };
        }
    };
    var sw = SubmitWorker{ .client = c2, .gate = &gate };
    const sub_th = try std.Thread.spawn(.{}, SubmitWorker.run, .{&sw});
    var sub_joined = false;
    defer if (!sub_joined) {
        gate.release_cb.set(io);
        sub_th.join();
    };
    try gate.entered_cb.waitTimeout(io, .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } });

    const JoinWorker = struct {
        client: *sdk.Client,
        join_returned: std.atomic.Value(bool) = .init(false),
        fn run(ctx: *@This()) void {
            ctx.client.join() catch {};
            ctx.join_returned.store(true, .release);
        }
    };
    var jw = JoinWorker{ .client = c2 };
    const join_th = try std.Thread.spawn(.{}, JoinWorker.run, .{&jw});
    var join_joined = false;
    defer if (!join_joined) {
        c2.close();
        gate.release_cb.set(io);
        join_th.join();
    };

    c2.close();
    try io.sleep(.fromMilliseconds(15), .awake);
    // `join()` MUST STILL be blocked because `observer.completed` has not returned yet!
    try std.testing.expect(!jw.join_returned.load(.acquire));

    gate.release_cb.set(io);
    join_th.join();
    join_joined = true;
    sub_th.join();
    sub_joined = true;
    try std.testing.expect(sw.err == null);
    try std.testing.expect(gate.cb_finished.load(.acquire));
    try std.testing.expect(jw.join_returned.load(.acquire));
}

test {
    _ = yaml_config;
}
