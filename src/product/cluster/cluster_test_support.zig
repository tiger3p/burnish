//! Shared helpers for ClusterNode live E2E test suites.
const std = @import("std");
const A = std.mem.Allocator;

pub fn testTokenHash() [32]u8 {
    @setEvalBranchQuota(10_000);
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("test-secret", &out, .{});
    return out;
}


pub fn httpResponseComplete(buf: []const u8, is_head_req: bool) bool {
    // Skip any leading `HTTP/1.1 100 Continue\r\n\r\n` interim response.
    var view = buf;
    if (std.mem.startsWith(u8, view, "HTTP/1.1 100 ")) {
        const csep = std.mem.indexOf(u8, view, "\r\n\r\n") orelse return false;
        view = view[csep + 4 ..];
    }
    const sep = std.mem.indexOf(u8, view, "\r\n\r\n") orelse return false;
    const head = view[0..sep];
    const body = view[sep + 4 ..];
    if (is_head_req) return true;
    const line_end = std.mem.indexOf(u8, head, "\r\n") orelse head.len;
    const status_line = head[0..line_end];
    if (std.mem.indexOf(u8, status_line, " 204 ") != null or std.mem.indexOf(u8, status_line, " 304 ") != null) {
        return true;
    }
    var rest = if (line_end + 2 <= head.len) head[line_end + 2 ..] else &.{};
    while (rest.len > 0) {
        const nl = std.mem.indexOf(u8, rest, "\r\n") orelse rest.len;
        const line = rest[0..nl];
        rest = if (nl + 2 <= rest.len) rest[nl + 2 ..] else &.{};
        if (std.ascii.startsWithIgnoreCase(line, "content-length:")) {
            const cl_str = std.mem.trim(u8, line["content-length:".len..], " \t");
            const cl = std.fmt.parseInt(usize, cl_str, 10) catch return false;
            return body.len >= cl;
        }
    }
    return false;
}

pub fn httpProbe(a: A, io: std.Io, addr: std.Io.net.IpAddress, req: []const u8) ![]u8 {
    var stream = try addr.connect(io, .{ .mode = .stream });
    defer stream.close(io);
    const fd = stream.socket.handle;
    var sent: usize = 0;
    while (sent < req.len) {
        const n = std.c.write(fd, req[sent..].ptr, req.len - sent);
        if (n <= 0) return error.WriteFailed;
        sent += @intCast(n);
    }
    const is_head_req = std.mem.startsWith(u8, req, "HEAD ");
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    var buf: [4096]u8 = undefined;
    while (!httpResponseComplete(out.items, is_head_req)) {
        const n = std.c.read(fd, &buf, buf.len);
        if (n == 0) break;
        if (n < 0) {
            if (std.posix.errno(n) == .INTR) continue;
            return error.ReadFailed;
        }
        try out.appendSlice(a, buf[0..@intCast(n)]);
    }
    return out.toOwnedSlice(a);
}

pub fn httpRequest(a: A, io: std.Io, addr: std.Io.net.IpAddress, method: []const u8, path: []const u8, extra_headers: []const u8, body: []const u8) !struct { status: u16, headers: []u8, body: []u8 } {
    var req_out: std.Io.Writer.Allocating = .init(a);
    defer req_out.deinit();
    try req_out.writer.print("{s} {s} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {d}\r\n{s}\r\n", .{
        method,
        path,
        body.len,
        extra_headers,
    });
    if (body.len != 0) try req_out.writer.writeAll(body);
    const raw = try httpProbe(a, io, addr, req_out.written());
    defer a.free(raw);

    const sep = std.mem.indexOf(u8, raw, "\r\n\r\n") orelse return error.InvalidHttpResponse;
    const head = raw[0..sep];
    const sp1 = std.mem.indexOfScalar(u8, head, ' ') orelse return error.InvalidHttpResponse;
    const rest = head[sp1 + 1 ..];
    const sp2 = std.mem.indexOfScalar(u8, rest, ' ') orelse rest.len;
    const status = try std.fmt.parseInt(u16, rest[0..sp2], 10);
    return .{
        .status = status,
        .headers = try a.dupe(u8, head),
        .body = try a.dupe(u8, raw[sep + 4 ..]),
    };
}

