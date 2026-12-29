//! Shared `<client.json>` loader and authenticated SDK connection lifecycle for
//! `burnish admin` and `burnish remote` / `burnish import` (`ZS-376`).
//!
//! Enforces bounded file reads, secret zeroization (`secureZero`), strict JSON
//! parsing (no unknown or duplicate fields), `credential` / `credential_file`,
//! `expected_domain` / `expected_domain_hex`, multi-seed `endpoints` fallback,
//! and bounded `awaitReadyTimeout`.
const std = @import("std");
const A = std.mem.Allocator;
const Io = std.Io;
const sdk = @import("../client.zig");
const wire = sdk.protocol;

pub const max_config_bytes: usize = 4 * 1024 * 1024;
pub const max_credential_file_bytes: usize = 16 * 1024;

pub const ClientOptionsJson = struct {
    endpoint: wire.routing.Endpoint = .{ .host = "", .port = 0, .server_name = "" },
    endpoints: []const wire.routing.Endpoint = &.{},
    trust: sdk.tls.Trust,
    credential: ?[]const u8 = null,
    credential_file: ?[]const u8 = null,
    expected_domain: ?[16]u8 = null,
    expected_domain_hex: ?[]const u8 = null,
    expected_client: ?[]const u8 = null,
    heap_bytes: usize = 32 * 1024 * 1024,
    active_calls: usize = 4,
    connections: ?usize = null,
    route_bytes: ?usize = null,
    frame_bytes: usize = 64 * 1024,
    worker_count: usize = 1,
    stack_bytes: ?usize = null,
    handshake_ns: u64 = 5 * std.time.ns_per_s,
    drain_ns: u64 = 2 * std.time.ns_per_s,
    certificate_bytes: usize = 64 * 1024,
    reconnect_base_ns: u64 = 50 * std.time.ns_per_ms,
    reconnect_max_ns: u64 = 2 * std.time.ns_per_s,
    default_input_limit: ?usize = null,
    default_response_bytes: ?usize = null,
    default_deadline_ns: ?u64 = null,
    default_value_limits: wire.values.Limits = .{ .nodes = 4096, .depth = 32 },
};

pub const ClientConfigFile = struct {
    client: ClientOptionsJson,
    input_bytes: usize = 256 * 1024,
    response_bytes: usize = 64 * 1024,
    deadline_ns: u64 = 30 * std.time.ns_per_s,
};

pub const OwnedEndpoint = struct {
    host: []u8,
    port: u16,
    server_name: []u8,
};

fn freeOwnedEndpoints(a: A, eps: []OwnedEndpoint) void {
    if (eps.len == 0) return;
    for (eps) |ep| {
        a.free(ep.host);
        a.free(ep.server_name);
    }
    a.free(eps);
}

fn cloneNonSecretEndpoints(a: A, c: ClientOptionsJson) ![]OwnedEndpoint {
    const has_single = c.endpoint.host.len != 0 or c.endpoint.server_name.len != 0;
    const total = c.endpoints.len + @as(usize, if (has_single) 1 else 0);
    if (total == 0) return &.{};
    const out = try a.alloc(OwnedEndpoint, total);
    var filled: usize = 0;
    errdefer {
        for (out[0..filled]) |ep| {
            a.free(ep.host);
            a.free(ep.server_name);
        }
        a.free(out);
    }
    for (c.endpoints) |ep| {
        const h = try a.dupe(u8, ep.host);
        errdefer a.free(h);
        const sn = try a.dupe(u8, ep.server_name);
        out[filled] = .{ .host = h, .port = ep.port, .server_name = sn };
        filled += 1;
    }
    if (has_single) {
        const h = try a.dupe(u8, c.endpoint.host);
        errdefer a.free(h);
        const sn = try a.dupe(u8, c.endpoint.server_name);
        out[filled] = .{ .host = h, .port = c.endpoint.port, .server_name = sn };
        filled += 1;
    }
    return out;
}

pub const ConnectedClient = struct {
    allocator: A,
    endpoints: []OwnedEndpoint,
    client: *sdk.Client,
    input_bytes: usize,
    response_bytes: usize,
    deadline_ns: u64,
    overall_deadline_ns: i96,

    pub fn open(a: A, io: Io, cfg_path: []const u8, timeout_override_ms: ?u64) !ConnectedClient {
        var eff_in_bytes: usize = 0;
        var eff_resp_bytes: usize = 0;
        var effective_deadline_ns: u64 = 0;
        var overall_deadline_ns: i96 = 0;
        var owned_eps: []OwnedEndpoint = &.{};
        errdefer freeOwnedEndpoints(a, owned_eps);

        const client: *sdk.Client = blk: {
            const raw = try readFileBounded(a, io, cfg_path, max_config_bytes);
            defer {
                std.crypto.secureZero(u8, raw);
                a.free(raw);
            }
            var cfg_scrub = sdk.json_fmt.ScrubbingAllocator.init(a);
            var parsed = try parseConfigSlice(cfg_scrub.allocator(), raw);
            defer {
                if (parsed.value.client.credential) |cred| std.crypto.secureZero(u8, @constCast(cred));
                parsed.deinit();
            }

            const cfg = parsed.value;
            const c = cfg.client;
            if (cfg.input_bytes == 0 or cfg.response_bytes == 0 or cfg.deadline_ns == 0) {
                return error.InvalidClientPlan;
            }
            eff_in_bytes = c.default_input_limit orelse cfg.input_bytes;
            eff_resp_bytes = c.default_response_bytes orelse cfg.response_bytes;
            const cfg_deadline_ns = c.default_deadline_ns orelse cfg.deadline_ns;
            if (eff_in_bytes == 0 or eff_resp_bytes == 0 or cfg_deadline_ns == 0) {
                return error.InvalidClientPlan;
            }
            if (c.reconnect_base_ns == 0 or c.reconnect_max_ns < c.reconnect_base_ns) {
                return error.InvalidClientPlan;
            }

            effective_deadline_ns = if (timeout_override_ms) |tms| dblk: {
                if (tms == 0) return error.InvalidArguments;
                break :dblk std.math.mul(u64, tms, std.time.ns_per_ms) catch return error.InvalidArguments;
            } else cfg_deadline_ns;

            if ((c.credential != null) == (c.credential_file != null)) return error.InvalidClientPlan;
            var file_secret: ?[]u8 = null;
            defer if (file_secret) |fs| {
                std.crypto.secureZero(u8, fs);
                a.free(fs);
            };
            const secret: []const u8 = if (c.credential) |cred| sblk: {
                if (cred.len == 0) return error.InvalidClientPlan;
                break :sblk cred;
            } else sblk: {
                const loaded = sdk.readSecretFile(a, io, c.credential_file.?, max_credential_file_bytes) catch |err| switch (err) {
                    error.SecretFileTooLarge => return error.InputTooLarge,
                    error.SecretFileEmpty => return error.InvalidClientPlan,
                    error.SecretFileChanged => return error.InputChanged,
                    else => return err,
                };
                file_secret = loaded;
                break :sblk loaded;
            };

            const expected_dom = try resolveExpectedDomain(c);

            var single_ep = c.endpoint;
            if (c.endpoints.len != 0 and single_ep.host.len == 0 and single_ep.port == 0 and single_ep.server_name.len == 0) {
                single_ep = c.endpoints[0];
            }

            const clamped_base_ns = @max(@as(u64, 1), @min(c.reconnect_base_ns, effective_deadline_ns));
            const clamped_max_ns = @max(clamped_base_ns, @min(c.reconnect_max_ns, effective_deadline_ns));

            owned_eps = try cloneNonSecretEndpoints(a, c);

            const sdk_opts = sdk.Options{
                .endpoint = single_ep,
                .endpoints = c.endpoints,
                .trust = c.trust,
                .credential = secret,
                .expected_domain = expected_dom,
                .expected_client = c.expected_client,
                .heap_bytes = c.heap_bytes,
                .active_calls = c.active_calls,
                .connections = c.connections,
                .route_bytes = c.route_bytes,
                .frame_bytes = c.frame_bytes,
                .worker_count = c.worker_count,
                .stack_bytes = c.stack_bytes orelse try sdk.Client.stackBytes(c.worker_count),
                .handshake_ns = @min(c.handshake_ns, effective_deadline_ns),
                .drain_ns = c.drain_ns,
                .certificate_bytes = c.certificate_bytes,
                .reconnect_base_ns = clamped_base_ns,
                .reconnect_max_ns = clamped_max_ns,
                .default_input_limit = eff_in_bytes,
                .default_response_bytes = eff_resp_bytes,
                .default_deadline_ns = effective_deadline_ns,
                .default_value_limits = c.default_value_limits,
            };

            const started_ns = Io.Clock.awake.now(io).nanoseconds;
            overall_deadline_ns = std.math.add(i96, started_ns, @as(i96, @intCast(effective_deadline_ns))) catch std.math.maxInt(i96);

            break :blk try sdk.Client.create(a, io, sdk_opts);
        };

        errdefer {
            client.close();
            client.join() catch |err| std.log.err("burnish client join failed on connect errdefer: {s}", .{@errorName(err)});
            client.destroy() catch |err| std.log.err("burnish client destroy failed on connect errdefer: {s}", .{@errorName(err)});
        }
        const now_before_wait = Io.Clock.awake.now(io).nanoseconds;
        if (now_before_wait >= overall_deadline_ns) return error.DeadlineExceeded;
        client.awaitReadyTimeout(@intCast(overall_deadline_ns - now_before_wait)) catch |err| {
            if (Io.Clock.awake.now(io).nanoseconds >= overall_deadline_ns and
                err != error.Unauthorized and err != error.Forbidden and
                err != error.WrongDomain and err != error.PrincipalChanged)
            {
                return error.DeadlineExceeded;
            }
            return err;
        };

        return .{
            .allocator = a,
            .endpoints = owned_eps,
            .client = client,
            .input_bytes = eff_in_bytes,
            .response_bytes = eff_resp_bytes,
            .deadline_ns = effective_deadline_ns,
            .overall_deadline_ns = overall_deadline_ns,
        };
    }

    pub fn resolveServerName(self: *const ConnectedClient, host: []const u8, port: u16) []const u8 {
        for (self.endpoints) |ep| {
            if (ep.port == port and std.mem.eql(u8, ep.host, host) and ep.server_name.len != 0) {
                return ep.server_name;
            }
        }
        for (self.endpoints) |ep| {
            if (std.mem.eql(u8, ep.host, host) and ep.server_name.len != 0) {
                return ep.server_name;
            }
        }
        return host;
    }

    pub fn callOptions(self: *const ConnectedClient, io: Io) !sdk.CallOptions {
        const now = Io.Clock.awake.now(io).nanoseconds;
        if (now >= self.overall_deadline_ns) return error.DeadlineExceeded;
        return .{
            .response_bytes = self.response_bytes,
            .deadline_ns = @intCast(@min(self.overall_deadline_ns - now, std.math.maxInt(u64))),
        };
    }

    pub fn close(self: *ConnectedClient) void {
        self.client.close();
        self.client.join() catch |err| std.log.err("burnish client join failed on close: {s}", .{@errorName(err)});
        self.client.destroy() catch |err| std.log.err("burnish client destroy failed on close (resource leak): {s}", .{@errorName(err)});
        freeOwnedEndpoints(self.allocator, self.endpoints);
    }
};

pub fn parseConfigSlice(a: A, raw: []const u8) !std.json.Parsed(ClientConfigFile) {
    return std.json.parseFromSlice(ClientConfigFile, a, raw, .{
        .ignore_unknown_fields = false,
        .duplicate_field_behavior = .@"error",
        .allocate = .alloc_always,
    });
}

pub fn resolveExpectedDomain(c: ClientOptionsJson) !?[16]u8 {
    var expected_dom: ?[16]u8 = c.expected_domain;
    if (c.expected_domain_hex) |dhex| {
        const decoded = try sdk.json_fmt.decodeHexFixed(16, dhex);
        if (expected_dom) |ed| {
            if (!std.mem.eql(u8, &ed, &decoded)) return error.InvalidClientPlan;
        }
        expected_dom = decoded;
    }
    return expected_dom;
}

pub fn readFileBounded(a: A, io: Io, path: []const u8, max_bytes: usize) ![]u8 {
    const f = try Io.Dir.cwd().openFile(io, path, .{});
    defer f.close(io);
    const len = std.math.cast(usize, try f.length(io)) orelse return error.InputTooLarge;
    if (len > max_bytes) return error.InputTooLarge;
    const buf = try a.alloc(u8, len);
    errdefer {
        std.crypto.secureZero(u8, buf);
        a.free(buf);
    }
    if (try f.readPositionalAll(io, buf, 0) != len or try f.length(io) != len) return error.InputChanged;
    return buf;
}

test "ZS-376 shared client_config loader parses credential_file, expected_domain_hex, and rejects conflicting domains" {
    const a = std.testing.allocator;
    const raw =
        \\{
        \\  "client": {
        \\    "endpoints": [{"host": "127.0.0.1", "port": 9000, "server_name": "localhost"}],
        \\    "trust": {"file": "ca.pem"},
        \\    "credential_file": "/run/secrets/token",
        \\    "expected_domain_hex": "0102030405060708090a0b0c0d0e0f10"
        \\  }
        \\}
    ;
    var parsed = try parseConfigSlice(a, raw);
    defer parsed.deinit();
    const dom = (try resolveExpectedDomain(parsed.value.client)).?;
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 }, &dom);
    try std.testing.expectEqualStrings("/run/secrets/token", parsed.value.client.credential_file.?);

    const conflict_raw =
        \\{
        \\  "client": {
        \\    "endpoints": [{"host": "127.0.0.1", "port": 9000, "server_name": "localhost"}],
        \\    "trust": {"file": "ca.pem"},
        \\    "credential": "tok",
        \\    "expected_domain": [1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1],
        \\    "expected_domain_hex": "02020202020202020202020202020202"
        \\  }
        \\}
    ;
    var cfg_scrub = sdk.json_fmt.ScrubbingAllocator.init(a);
    var parsed_c = try parseConfigSlice(cfg_scrub.allocator(), conflict_raw);
    defer parsed_c.deinit();
    try std.testing.expectError(error.InvalidClientPlan, resolveExpectedDomain(parsed_c.value.client));

    // ZS-401: non-secret endpoint cloning preserves host/port/server_name after scrubbed parse arena unwinds.
    const cloned = try cloneNonSecretEndpoints(a, parsed.value.client);
    defer freeOwnedEndpoints(a, cloned);
    try std.testing.expectEqual(@as(usize, 1), cloned.len);
    try std.testing.expectEqualStrings("127.0.0.1", cloned[0].host);
    try std.testing.expectEqual(@as(u16, 9000), cloned[0].port);
    try std.testing.expectEqualStrings("localhost", cloned[0].server_name);
}
