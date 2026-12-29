//! Shared client/gateway/CLI utilities: strict `host:port` parsing and
//! bounded secret-file reading with mandatory buffer zeroization.
const std = @import("std");

pub const HostPort = struct {
    host: []const u8,
    port: u16,
    is_ipv6_literal: bool = false,
};

pub fn parsePortStrict(raw: []const u8) error{InvalidAddress}!u16 {
    if (raw.len == 0 or raw.len > 5) return error.InvalidAddress;
    for (raw) |c| {
        if (c < '0' or c > '9') return error.InvalidAddress;
    }
    return std.fmt.parseInt(u16, raw, 10) catch return error.InvalidAddress;
}

pub fn validateUnbracketedHost(host: []const u8) error{InvalidAddress}!void {
    if (host.len == 0 or host.len > 253) return error.InvalidAddress;
    for (host) |c| {
        if (c <= 0x20 or c >= 0x7F or c == ':' or c == '[' or c == ']' or c == '=') {
            return error.InvalidAddress;
        }
    }
}

/// Strict `host:port` / `[ipv6]:port` parser shared across CLI, YAML config,
/// and HTTP gateway. Rejects unbracketed IPv6 literals, non-IPv6 bracketed
/// hosts, signed/underscored ports, control/whitespace bytes, and `=`.
pub fn parseHostPort(spec: []const u8) error{InvalidAddress}!HostPort {
    if (spec.len == 0) return error.InvalidAddress;
    if (spec[0] == '[') {
        const rb = std.mem.indexOfScalar(u8, spec, ']') orelse return error.InvalidAddress;
        if (rb <= 1 or rb + 2 > spec.len or spec[rb + 1] != ':') return error.InvalidAddress;
        const host = spec[1..rb];
        const port = try parsePortStrict(spec[rb + 2 ..]);
        _ = std.Io.net.Ip6Address.parse(host, port) catch return error.InvalidAddress;
        return .{ .host = host, .port = port, .is_ipv6_literal = true };
    }
    const colon = std.mem.lastIndexOfScalar(u8, spec, ':') orelse return error.InvalidAddress;
    const host = spec[0..colon];
    try validateUnbracketedHost(host);
    const port = try parsePortStrict(spec[colon + 1 ..]);
    return .{ .host = host, .port = port, .is_ipv6_literal = false };
}

pub const SecretFileError = error{
    SecretFileTooLarge,
    SecretFileEmpty,
    SecretFileChanged,
};

/// Read a secret file with a strict byte bound, trailing CR/LF trimming,
/// concurrent-modification length verification, and `secureZero` scrubbing of
/// any temporary or error-path buffer before freeing.
pub fn readSecretFile(
    a: std.mem.Allocator,
    io: std.Io,
    path: []const u8,
    max_bytes: usize,
) ![]u8 {
    const f = try std.Io.Dir.cwd().openFile(io, path, .{});
    defer f.close(io);
    const len = std.math.cast(usize, try f.length(io)) orelse return error.SecretFileTooLarge;
    if (len == 0) return error.SecretFileEmpty;
    if (len > max_bytes) return error.SecretFileTooLarge;
    const raw = try a.alloc(u8, len);
    errdefer {
        std.crypto.secureZero(u8, raw);
        a.free(raw);
    }
    if (try f.readPositionalAll(io, raw, 0) != len or try f.length(io) != len) {
        return error.SecretFileChanged;
    }
    const trimmed = std.mem.trimEnd(u8, raw, "\r\n");
    if (trimmed.len == 0) return error.SecretFileEmpty;
    if (trimmed.len == raw.len) return raw;
    const out = try a.dupe(u8, trimmed);
    std.crypto.secureZero(u8, raw);
    a.free(raw);
    return out;
}

test "parseHostPort enforces strict decimal ports and IPv6 bracketing" {
    const a4 = try parseHostPort("127.0.0.1:9000");
    try std.testing.expectEqualStrings("127.0.0.1", a4.host);
    try std.testing.expectEqual(@as(u16, 9000), a4.port);
    try std.testing.expect(!a4.is_ipv6_literal);

    const a6 = try parseHostPort("[::1]:0");
    try std.testing.expectEqualStrings("::1", a6.host);
    try std.testing.expectEqual(@as(u16, 0), a6.port);
    try std.testing.expect(a6.is_ipv6_literal);

    try std.testing.expectError(error.InvalidAddress, parseHostPort("127.0.0.1:+8080"));
    try std.testing.expectError(error.InvalidAddress, parseHostPort("127.0.0.1:8_080"));
    try std.testing.expectError(error.InvalidAddress, parseHostPort("::1:9000"));
    try std.testing.expectError(error.InvalidAddress, parseHostPort("[example.com]:9000"));
    try std.testing.expectError(error.InvalidAddress, parseHostPort(":9000"));
    try std.testing.expectError(error.InvalidAddress, parseHostPort("a=b:9000"));
}
