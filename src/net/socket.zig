//! Nonblocking TCP primitives used only by the readiness owner.
const std = @import("std");
const builtin = @import("builtin");

/// Resolve `host:port` to its first IPv4/IPv6 address without risking synchronous
/// bounded-queue self-deadlock in `std.Io.net.HostName.lookup` when DNS returns
/// >16 A/AAAA records (e.g. Kubernetes headless services or multi-AZ records).
pub fn resolveHost(io: std.Io, host: []const u8, port: u16) !std.Io.net.IpAddress {
    if (std.Io.net.IpAddress.resolve(io, host, port)) |address| return address else |_| {}
    const HostName = std.Io.net.HostName;
    const validated = try HostName.init(host);
    if (comptime builtin.link_libc) {
        return resolveHostLibc(host, port);
    }
    var addresses: [64]HostName.LookupResult = undefined;
    var queue = std.Io.Queue(HostName.LookupResult).init(&addresses);
    try validated.lookup(io, &queue, .{ .port = port });
    while (true) {
        const result = queue.getOneUncancelable(io) catch break;
        switch (result) {
            .address => |address| return address,
            .canonical_name => {},
        }
    }
    return error.NoAddressReturned;
}

fn resolveHostLibc(host: []const u8, port: u16) !std.Io.net.IpAddress {
    var name_buf: [256]u8 = undefined;
    if (host.len >= name_buf.len) return error.NameTooLong;
    @memcpy(name_buf[0..host.len], host);
    name_buf[host.len] = 0;
    const name_c: [:0]const u8 = name_buf[0..host.len :0];

    var port_buf: [8]u8 = undefined;
    const port_s = std.fmt.bufPrint(port_buf[0 .. port_buf.len - 1], "{d}", .{port}) catch return error.Unexpected;
    port_buf[port_s.len] = 0;
    const port_c: [:0]const u8 = port_buf[0..port_s.len :0];

    const hints: std.posix.addrinfo = std.mem.zeroInit(std.posix.addrinfo, .{
        .family = std.c.AF.UNSPEC,
        .socktype = std.c.SOCK.STREAM,
        .protocol = std.c.IPPROTO.TCP,
    });
    var res: ?*std.posix.addrinfo = null;
    while (true) {
        switch (std.posix.system.getaddrinfo(name_c.ptr, port_c.ptr, &hints, &res)) {
            @as(std.posix.system.EAI, @fromBackingInt(@intCast(0))) => break,
            .SYSTEM => switch (std.posix.errno(-1)) {
                .INTR => continue,
                else => return error.Unexpected,
            },
            .ADDRFAMILY, .FAMILY => return error.AddressFamilyUnsupported,
            .AGAIN, .FAIL => return error.NameServerFailure,
            .MEMORY => return error.SystemResources,
            .NODATA, .NONAME => return error.UnknownHostName,
            else => return error.Unexpected,
        }
    }
    defer if (res) |some| std.posix.system.freeaddrinfo(some);

    var it = res;
    while (it) |info| : (it = info.next) {
        const addr = info.addr orelse continue;
        switch (addr.family) {
            std.c.AF.INET => {
                const in: *const std.c.sockaddr.in = @ptrCast(@alignCast(addr));
                return .{ .ip4 = .{
                    .bytes = @bitCast(in.addr),
                    .port = std.mem.bigToNative(u16, in.port),
                } };
            },
            std.c.AF.INET6 => {
                const in6: *const std.c.sockaddr.in6 = @ptrCast(@alignCast(addr));
                return .{ .ip6 = .{
                    .bytes = in6.addr,
                    .port = std.mem.bigToNative(u16, in6.port),
                    .flow = in6.flowinfo,
                    .interface = .{ .index = in6.scope_id },
                } };
            },
            else => continue,
        }
    }
    return error.NoAddressReturned;
}
pub fn nonblocking(fd: std.posix.fd_t) !void {
    const flags = while (true) {
        const n = std.c.fcntl(fd, std.c.F.GETFL);
        if (n >= 0) break n;
        if (std.posix.errno(n) != .INTR) return error.SocketFlagsFailed;
    };
    while (std.c.fcntl(fd, std.c.F.SETFL, flags | @as(c_int, @bitCast(std.c.O{ .NONBLOCK = true }))) < 0) {
        if (std.posix.errno(-1) != .INTR) return error.SocketFlagsFailed;
    }
    while (std.c.fcntl(fd, std.c.F.SETFD, @as(c_int, std.c.FD_CLOEXEC)) < 0) {
        if (std.posix.errno(-1) != .INTR) return error.SocketFlagsFailed;
    }
}
/// Framing/batching belongs to the protocol owner. Small credit, completion
/// and request frames must not wait for kernel small-packet coalescing.
fn noDelay(fd: std.posix.fd_t) !void {
    const enabled: c_int = 1;
    while (std.c.setsockopt(fd, std.c.IPPROTO.TCP, std.c.TCP.NODELAY, @ptrCast(&enabled), @sizeOf(c_int)) < 0) {
        if (std.posix.errno(-1) != .INTR) return error.SocketOptionFailed;
    }
}
/// Prevent peer disconnect writes from killing embedding host processes with
/// `SIGPIPE` on Darwin/BSD without mutating process-wide signal handlers.
fn noSigPipe(fd: std.posix.fd_t) !void {
    if (comptime @hasDecl(std.c.SO, "NOSIGPIPE")) {
        const enabled: c_int = 1;
        while (std.c.setsockopt(fd, std.c.SOL.SOCKET, std.c.SO.NOSIGPIPE, @ptrCast(&enabled), @sizeOf(c_int)) < 0) {
            if (std.posix.errno(-1) != .INTR) return error.SocketOptionFailed;
        }
    }
}
pub fn failure(code: std.posix.E) anyerror {
    return switch (code) {
        .CONNREFUSED => error.ConnectionRefused,
        .CONNRESET => error.ConnectionResetByPeer,
        .NETUNREACH => error.NetworkUnreachable,
        .HOSTUNREACH => error.HostUnreachable,
        .TIMEDOUT => error.ConnectionTimedOut,
        else => error.SocketFailure,
    };
}
pub fn connect(address: std.Io.net.IpAddress) !std.posix.fd_t {
    const fd = std.c.socket(if (address == .ip4) std.c.AF.INET else std.c.AF.INET6, std.c.SOCK.STREAM, std.c.IPPROTO.TCP);
    if (fd < 0) return error.SocketCreateFailed;
    errdefer _ = std.c.close(fd);
    try nonblocking(fd);
    try noDelay(fd);
    try noSigPipe(fd);
    const Sockaddr = union { ip4: std.c.sockaddr.in, ip6: std.c.sockaddr.in6 };
    var addr: Sockaddr = switch (address) {
        .ip4 => |a| .{ .ip4 = .{ .port = std.mem.nativeToBig(u16, a.port), .addr = @bitCast(a.bytes) } },
        .ip6 => |a| .{ .ip6 = .{ .port = std.mem.nativeToBig(u16, a.port), .addr = a.bytes, .flowinfo = a.flow, .scope_id = a.interface.index } },
    };
    const length: std.c.socklen_t = if (address == .ip4) @sizeOf(std.c.sockaddr.in) else @sizeOf(std.c.sockaddr.in6);
    if (std.c.connect(fd, @ptrCast(&addr), length) < 0) switch (std.posix.errno(-1)) {
        .INPROGRESS, .INTR, .ALREADY => {}, // Readiness/SO_ERROR completes the attempt.
        else => |err| return failure(err),
    };
    return fd;
}
pub fn connected(fd: std.posix.fd_t) !void {
    var code: c_int = 0;
    var len: std.c.socklen_t = @sizeOf(c_int);
    while (std.c.getsockopt(fd, std.c.SOL.SOCKET, std.c.SO.ERROR, &code, &len) < 0) {
        if (std.posix.errno(-1) != .INTR) return error.SocketStatusFailed;
    }
    if (code != 0) return failure(@fromBackingInt(@intCast(code)));
}
pub fn accept(fd: std.posix.fd_t) !?std.posix.fd_t {
    while (true) {
        const accepted = std.c.accept(fd, null, null);
        if (accepted >= 0) {
            // Per-accepted-socket setup failures (e.g. Darwin/BSD `EINVAL`/`ECONNRESET`
            // from `setsockopt(TCP_NODELAY)` when a peer sends TCP RST right after
            // handshake) belong only to that accepted connection: discard ONLY `accepted`
            // and keep accepting instead of killing the listening socket (`ZS-372`).
            nonblocking(accepted) catch {
                _ = std.c.close(accepted);
                continue;
            };
            noDelay(accepted) catch {
                _ = std.c.close(accepted);
                continue;
            };
            noSigPipe(accepted) catch {
                _ = std.c.close(accepted);
                continue;
            };
            return accepted;
        }
        switch (std.posix.errno(-1)) {
            .INTR,
            .CONNABORTED,
            .CONNRESET,
            .PROTO,
            .NETDOWN,
            .NOPROTOOPT,
            .HOSTDOWN,
            .HOSTUNREACH,
            .OPNOTSUPP,
            .NETUNREACH,
            => continue,
            .AGAIN => return null,
            .MFILE, .NFILE, .NOBUFS, .NOMEM => return error.TransientAcceptExhausted,
            else => |err| return failure(err),
        }
    }
}
