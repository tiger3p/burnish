//! OpenSSL only owns TLS state. The connection driver owns the nonblocking fd,
//! readiness, byte reservations, input borrows and actual shutdown deadline.
const std = @import("std");
const sockets = @import("socket.zig");
const c = @import("openssl.zig");
pub const Role = enum { client, server };
pub const Wait = enum { read, write };
pub const Step = union(enum) { ready: usize, wait: Wait, closed };
pub const Trust = union(enum) { system, file: [:0]const u8 };
pub const Context = struct {
    raw: *c.SSL_CTX,
    role: Role,
    fn create(role: Role, certificate_bytes: usize) !Context {
        if (certificate_bytes == 0 or certificate_bytes > std.math.maxInt(c_long)) return error.InvalidTlsLimits;
        const version = c.OpenSSL_version_num();
        if (version < 0x30000000 or version >= 0x40000000) return error.UnsupportedTlsLibrary;
        c.ERR_clear_error();
        const raw = c.SSL_CTX_new(if (role == .client) c.TLS_client_method() else c.TLS_server_method()) orelse return error.TlsContextFailed;
        errdefer c.SSL_CTX_free(raw);
        if (c.SSL_CTX_ctrl(raw, c.SSL_CTRL_SET_MIN_PROTO_VERSION, c.TLS1_2_VERSION, null) != 1) return error.TlsConfigurationFailed;
        _ = c.SSL_CTX_ctrl(raw, c.SSL_CTRL_SET_MAX_CERT_LIST, @intCast(certificate_bytes), null);
        return .{ .raw = raw, .role = role };
    }
    pub fn client(trust: Trust, certificate_bytes: usize) !Context {
        const self = try create(.client, certificate_bytes);
        errdefer c.SSL_CTX_free(self.raw);
        c.SSL_CTX_set_verify(self.raw, c.SSL_VERIFY_PEER, null);
        const ok = switch (trust) {
            .system => c.SSL_CTX_set_default_verify_paths(self.raw),
            .file => |path| c.SSL_CTX_load_verify_locations(self.raw, path, null),
        };
        if (ok != 1) return error.TlsTrustFailed;
        return self;
    }
    pub fn server(certificate: [:0]const u8, private_key: [:0]const u8, certificate_bytes: usize) !Context {
        const self = try create(.server, certificate_bytes);
        errdefer c.SSL_CTX_free(self.raw);
        // A library must not prompt on the host application's stdin. Encrypted
        // keys require an explicit credential provider rather than a UI prompt.
        c.SSL_CTX_set_default_passwd_cb(self.raw, rejectPasswordPrompt);
        if (c.SSL_CTX_use_certificate_chain_file(self.raw, certificate) != 1 or c.SSL_CTX_use_PrivateKey_file(self.raw, private_key, c.SSL_FILETYPE_PEM) != 1 or c.SSL_CTX_check_private_key(self.raw) != 1) return error.TlsCertificateFailed;
        return self;
    }
    fn rejectPasswordPrompt(_: [*]u8, _: c_int, _: c_int, _: ?*anyopaque) callconv(.c) c_int {
        return 0;
    }
    /// Increment OpenSSL's atomic `SSL_CTX` refcount so callers may hand a
    /// live context across threads while a concurrent reload swaps the owner's slot.
    pub fn retain(self: Context) !Context {
        if (c.SSL_CTX_up_ref(self.raw) != 1) return error.TlsContextFailed;
        return self;
    }
    /// SSL_new retains the native context. Existing SSL connections may finish
    /// after this immutable configuration owner releases its own reference.
    pub fn deinit(self: *Context) void {
        c.SSL_CTX_free(self.raw);
        self.* = undefined;
    }
};
pub const Connection = struct {
    raw: *c.SSL,
    handshaken: bool = false,
    pending_write: ?[]const u8 = null,
    /// fd stays owned by the driver and must survive this connection. Context
    /// and endpoint strings are consumed synchronously, not borrowed afterwards.
    pub fn init(context: Context, fd: std.posix.fd_t, server_name: ?[:0]const u8) !Connection {
        if ((context.role == .client) != (server_name != null)) return error.InvalidTlsEndpoint;
        try sockets.nonblocking(fd);
        c.ERR_clear_error();
        const raw = c.SSL_new(context.raw) orelse return error.TlsConnectionFailed;
        errdefer c.SSL_free(raw);
        if (c.SSL_set_fd(raw, fd) != 1) return error.TlsConfigurationFailed;
        if (context.role == .client) {
            const name = server_name.?;
            if (name.len == 0) return error.InvalidTlsEndpoint;
            if (std.Io.net.IpAddress.parse(name, 0)) |_| {
                if (c.X509_VERIFY_PARAM_set1_ip_asc(c.SSL_get0_param(raw), name) != 1) return error.TlsConfigurationFailed;
            } else |_| {
                if (c.SSL_set1_host(raw, name) != 1 or c.SSL_ctrl(raw, c.SSL_CTRL_SET_TLSEXT_HOSTNAME, c.TLSEXT_NAMETYPE_host_name, @ptrCast(@constCast(name.ptr))) != 1) return error.TlsConfigurationFailed;
            }
            c.SSL_set_connect_state(raw);
        } else c.SSL_set_accept_state(raw);
        return .{ .raw = raw };
    }
    fn outcome(self: *Connection, result: c_int) !Step {
        return switch (c.SSL_get_error(self.raw, result)) {
            c.SSL_ERROR_WANT_READ => .{ .wait = .read },
            c.SSL_ERROR_WANT_WRITE => .{ .wait = .write },
            c.SSL_ERROR_ZERO_RETURN => .closed,
            c.SSL_ERROR_SYSCALL => error.TlsTransportFailed,
            else => error.TlsFailed,
        };
    }
    pub fn handshake(self: *Connection) !Step {
        if (self.handshaken) return .{ .ready = 0 };
        c.ERR_clear_error();
        const result = c.SSL_do_handshake(self.raw);
        if (result != 1) return self.outcome(result);
        self.handshaken = true;
        return .{ .ready = 0 };
    }
    pub fn hasPendingRead(self: *const Connection) bool {
        return self.handshaken and c.SSL_pending(self.raw) > 0;
    }
    pub fn read(self: *Connection, destination: []u8) !Step {
        if (!self.handshaken) return error.TlsNotReady;
        if (destination.len == 0) return error.EmptyTlsRead;
        c.ERR_clear_error();
        var received: usize = 0;
        const result = c.SSL_read_ex(self.raw, destination.ptr, destination.len, &received);
        if (result != 1) return self.outcome(result);
        return .{ .ready = received };
    }
    /// On wait the same slice MUST remain alive and be resubmitted unchanged.
    /// Other frames cannot overtake a partly written TLS record.
    pub fn write(self: *Connection, input: []const u8) !Step {
        if (!self.handshaken) return error.TlsNotReady;
        if (input.len == 0) return error.EmptyTlsWrite;
        if (self.pending_write) |pending| if (pending.ptr != input.ptr or pending.len != input.len) return error.ChangedTlsWrite;
        c.ERR_clear_error();
        var sent: usize = 0;
        const result = c.SSL_write_ex(self.raw, input.ptr, input.len, &sent);
        if (result != 1) {
            const out = try self.outcome(result);
            if (out == .wait) self.pending_write = input;
            return out;
        }
        self.pending_write = null;
        return .{ .ready = sent };
    }
    pub fn shutdown(self: *Connection) !Step {
        if (self.pending_write != null) return error.TlsWritePending;
        c.ERR_clear_error();
        const result = c.SSL_shutdown(self.raw);
        if (result == 1) return .closed;
        if (result == 0) return .{ .wait = .read };
        return self.outcome(result);
    }
    /// No SSL operation or write borrow may still be executing on another thread.
    /// SSL_free does not close the driver's fd or prove server work has stopped.
    pub fn deinit(self: *Connection) void {
        c.SSL_free(self.raw);
        self.* = undefined;
    }
};
test "TLS context keeps library allocation and driver fd ownership separate" {
    var context = try Context.client(.system, 64 * 1024);
    defer context.deinit();
    var fds: [2]std.posix.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, &fds));
    defer _ = std.c.close(fds[0]);
    defer _ = std.c.close(fds[1]);
    var connection = try Connection.init(context, fds[0], "localhost");
    try std.testing.expectEqualDeep(Step{ .wait = .read }, try connection.handshake());
    connection.deinit();
    try std.testing.expect(std.c.fcntl(fds[0], std.c.F.GETFL) >= 0);
}
