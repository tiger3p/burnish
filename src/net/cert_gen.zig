//! In-process OpenSSL 3 ECDSA P-256 CA + localhost node certificate generator.
//!
//! Used by `burnish up` so native installs (`brew`, `install.sh`, release tarballs)
//! bootstrap private `0o600` TLS credentials in <1 ms without shelling out to an
//! external `openssl` binary or reusing public test fixtures.
const std = @import("std");
const c = @import("openssl.zig");
const tls = @import("tls.zig");

const EVP_PKEY = opaque {};
const EVP_PKEY_CTX = opaque {};
const EVP_MD = opaque {};
const OSSL_LIB_CTX = opaque {};
const X509 = opaque {};
const X509_NAME = opaque {};
const X509_EXTENSION = opaque {};
const ASN1_INTEGER = opaque {};
const ASN1_TIME = opaque {};
const BIGNUM = opaque {};
const BIO = opaque {};
const BIO_METHOD = opaque {};
const LHASH_CONF = opaque {};

/// Oversized zero-initialized buffer matching OpenSSL 3 `struct v3_ext_ctx`
/// (`/* Maybe more here */` in `<openssl/x509v3.h>`).
const X509V3_CTX = extern struct {
    words: [32]usize = @splat(0),
};

const MBSTRING_ASC: c_int = 0x1000 | 1;

extern "crypto" fn EVP_PKEY_CTX_new_from_name(?*OSSL_LIB_CTX, [*:0]const u8, ?[*:0]const u8) ?*EVP_PKEY_CTX;
extern "crypto" fn EVP_PKEY_CTX_free(*EVP_PKEY_CTX) void;
extern "crypto" fn EVP_PKEY_keygen_init(*EVP_PKEY_CTX) c_int;
extern "crypto" fn EVP_PKEY_CTX_ctrl_str(*EVP_PKEY_CTX, [*:0]const u8, [*:0]const u8) c_int;
extern "crypto" fn EVP_PKEY_keygen(*EVP_PKEY_CTX, *?*EVP_PKEY) c_int;
extern "crypto" fn EVP_PKEY_free(*EVP_PKEY) void;
extern "crypto" fn EVP_sha256() ?*const EVP_MD;

extern "crypto" fn BN_new() ?*BIGNUM;
extern "crypto" fn BN_free(*BIGNUM) void;
extern "crypto" fn BN_rand(*BIGNUM, c_int, c_int, c_int) c_int;
extern "crypto" fn BN_to_ASN1_INTEGER(*const BIGNUM, ?*ASN1_INTEGER) ?*ASN1_INTEGER;

extern "crypto" fn X509_new() ?*X509;
extern "crypto" fn X509_free(*X509) void;
extern "crypto" fn X509_set_version(*X509, c_long) c_int;
extern "crypto" fn X509_get_serialNumber(*X509) ?*ASN1_INTEGER;
extern "crypto" fn X509_gmtime_adj(?*ASN1_TIME, c_long) ?*ASN1_TIME;
extern "crypto" fn X509_getm_notBefore(*const X509) ?*ASN1_TIME;
extern "crypto" fn X509_getm_notAfter(*const X509) ?*ASN1_TIME;
extern "crypto" fn X509_set_pubkey(*X509, *EVP_PKEY) c_int;
extern "crypto" fn X509_get_subject_name(*const X509) ?*X509_NAME;
extern "crypto" fn X509_set_issuer_name(*X509, *const X509_NAME) c_int;
extern "crypto" fn X509_NAME_add_entry_by_txt(*X509_NAME, [*:0]const u8, c_int, [*]const u8, c_int, c_int, c_int) c_int;
extern "crypto" fn X509_add_ext(*X509, *X509_EXTENSION, c_int) c_int;
extern "crypto" fn X509_EXTENSION_free(*X509_EXTENSION) void;
extern "crypto" fn X509_sign(*X509, *EVP_PKEY, *const EVP_MD) c_int;

extern "crypto" fn OBJ_txt2nid([*:0]const u8) c_int;
extern "crypto" fn X509V3_set_ctx(*X509V3_CTX, ?*X509, ?*X509, ?*anyopaque, ?*anyopaque, c_int) void;
extern "crypto" fn X509V3_EXT_conf_nid(?*LHASH_CONF, *X509V3_CTX, c_int, [*:0]const u8) ?*X509_EXTENSION;

extern "crypto" fn BIO_new(*const BIO_METHOD) ?*BIO;
extern "crypto" fn BIO_s_mem() ?*const BIO_METHOD;
extern "crypto" fn BIO_read(*BIO, [*]u8, c_int) c_int;
extern "crypto" fn BIO_free(*BIO) c_int;
extern "crypto" fn PEM_write_bio_X509(*BIO, *const X509) c_int;
extern "crypto" fn PEM_write_bio_PrivateKey(*BIO, *const EVP_PKEY, ?*const anyopaque, ?[*]const u8, c_int, ?*const anyopaque, ?*anyopaque) c_int;

pub const GeneratedPems = struct {
    ca_pem: []u8,
    node_cert_pem: []u8,
    node_key_pem: []u8,

    pub fn deinit(self: *GeneratedPems, a: std.mem.Allocator) void {
        std.crypto.secureZero(u8, self.node_key_pem);
        a.free(self.node_key_pem);
        a.free(self.node_cert_pem);
        a.free(self.ca_pem);
        self.* = undefined;
    }
};

fn generateEcP256Key() !*EVP_PKEY {
    const ctx = EVP_PKEY_CTX_new_from_name(null, "EC", null) orelse return error.TlsKeygenFailed;
    defer EVP_PKEY_CTX_free(ctx);
    if (EVP_PKEY_keygen_init(ctx) != 1) return error.TlsKeygenFailed;
    if (EVP_PKEY_CTX_ctrl_str(ctx, "ec_paramgen_curve", "P-256") != 1) return error.TlsKeygenFailed;
    var pkey: ?*EVP_PKEY = null;
    if (EVP_PKEY_keygen(ctx, &pkey) != 1 or pkey == null) return error.TlsKeygenFailed;
    return pkey.?;
}

fn assignRandomSerial(cert: *X509) !void {
    const bn = BN_new() orelse return error.TlsCertBuildFailed;
    defer BN_free(bn);
    // 127-bit random integer with top=0 ensures a non-zero positive RFC 5280 serial (< 20 octets).
    if (BN_rand(bn, 127, 0, 0) != 1) return error.TlsCertBuildFailed;
    const serial = X509_get_serialNumber(cert) orelse return error.TlsCertBuildFailed;
    if (BN_to_ASN1_INTEGER(bn, serial) == null) return error.TlsCertBuildFailed;
}

fn initCertHeader(cert: *X509, pubkey: *EVP_PKEY, common_name: []const u8, days: u32) !void {
    if (X509_set_version(cert, 2) != 1) return error.TlsCertBuildFailed;
    try assignRandomSerial(cert);
    const nb = X509_getm_notBefore(cert) orelse return error.TlsCertBuildFailed;
    const na = X509_getm_notAfter(cert) orelse return error.TlsCertBuildFailed;
    if (X509_gmtime_adj(nb, -86_400) == null) return error.TlsCertBuildFailed;
    const span_secs: c_long = @as(c_long, @intCast(days)) * 86_400;
    if (X509_gmtime_adj(na, span_secs) == null) return error.TlsCertBuildFailed;
    if (X509_set_pubkey(cert, pubkey) != 1) return error.TlsCertBuildFailed;
    const subj = X509_get_subject_name(cert) orelse return error.TlsCertBuildFailed;
    if (X509_NAME_add_entry_by_txt(subj, "CN", MBSTRING_ASC, common_name.ptr, @intCast(common_name.len), -1, 0) != 1) {
        return error.TlsCertBuildFailed;
    }
}

fn addExtension(issuer: *X509, subject: *X509, name: [*:0]const u8, value: [*:0]const u8) !void {
    const nid = OBJ_txt2nid(name);
    if (nid == 0) return error.TlsCertBuildFailed;
    var ctx = X509V3_CTX{};
    X509V3_set_ctx(&ctx, issuer, subject, null, null, 0);
    const ext = X509V3_EXT_conf_nid(null, &ctx, nid, value) orelse return error.TlsCertBuildFailed;
    defer X509_EXTENSION_free(ext);
    if (X509_add_ext(subject, ext, -1) != 1) return error.TlsCertBuildFailed;
}

fn drainBioAlloc(a: std.mem.Allocator, bio: *BIO, scrub_on_err: bool) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer {
        if (scrub_on_err) std.crypto.secureZero(u8, out.items);
        out.deinit(a);
    }
    var chunk: [2048]u8 = undefined;
    defer if (scrub_on_err) std.crypto.secureZero(u8, &chunk);
    while (true) {
        const n = BIO_read(bio, &chunk, chunk.len);
        if (n <= 0) break;
        try out.appendSlice(a, chunk[0..@intCast(n)]);
    }
    if (out.items.len == 0) return error.TlsCertBuildFailed;
    return out.toOwnedSlice(a);
}

fn certToPemAlloc(a: std.mem.Allocator, cert: *const X509) ![]u8 {
    const method = BIO_s_mem() orelse return error.TlsCertBuildFailed;
    const bio = BIO_new(method) orelse return error.TlsCertBuildFailed;
    defer _ = BIO_free(bio);
    if (PEM_write_bio_X509(bio, cert) != 1) return error.TlsCertBuildFailed;
    return drainBioAlloc(a, bio, false);
}

fn privateKeyToPemAlloc(a: std.mem.Allocator, key: *const EVP_PKEY) ![]u8 {
    const method = BIO_s_mem() orelse return error.TlsCertBuildFailed;
    const bio = BIO_new(method) orelse return error.TlsCertBuildFailed;
    defer _ = BIO_free(bio);
    if (PEM_write_bio_PrivateKey(bio, key, null, null, 0, null, null) != 1) return error.TlsCertBuildFailed;
    return drainBioAlloc(a, bio, true);
}

fn shouldAppendExtraIp(ip: []const u8) bool {
    if (ip.len == 0) return false;
    if (std.mem.eql(u8, ip, "127.0.0.1") or
        std.mem.eql(u8, ip, "::1") or
        std.mem.eql(u8, ip, "0.0.0.0") or
        std.mem.eql(u8, ip, "::"))
    {
        return false;
    }
    for (ip) |ch| {
        if (!std.ascii.isAlphanumeric(ch) and ch != '.' and ch != ':') return false;
    }
    return true;
}

/// Generate a fresh self-signed local ECDSA P-256 CA (`ca_pem`) and a node TLS
/// certificate/private key (`node_cert_pem`, `node_key_pem`) valid for `localhost`,
/// `127.0.0.1`, `::1`, and an optional concrete bind IP (`extra_san_ip`).
/// The ephemeral CA private key never touches disk and is freed immediately.
pub fn generateLocalCaAndNodePem(a: std.mem.Allocator, extra_san_ip: ?[]const u8) !GeneratedPems {
    c.ERR_clear_error();
    defer c.ERR_clear_error();

    const md = EVP_sha256() orelse return error.TlsCertBuildFailed;

    const ca_key = try generateEcP256Key();
    defer EVP_PKEY_free(ca_key);
    const ca_cert = X509_new() orelse return error.TlsCertBuildFailed;
    defer X509_free(ca_cert);

    try initCertHeader(ca_cert, ca_key, "burnish-local-ca", 3650);
    const ca_subj = X509_get_subject_name(ca_cert) orelse return error.TlsCertBuildFailed;
    if (X509_set_issuer_name(ca_cert, ca_subj) != 1) return error.TlsCertBuildFailed;
    try addExtension(ca_cert, ca_cert, "basicConstraints", "critical,CA:TRUE");
    try addExtension(ca_cert, ca_cert, "keyUsage", "critical,keyCertSign,cRLSign");
    try addExtension(ca_cert, ca_cert, "subjectKeyIdentifier", "hash");
    if (X509_sign(ca_cert, ca_key, md) <= 0) return error.TlsCertBuildFailed;

    const node_key = try generateEcP256Key();
    defer EVP_PKEY_free(node_key);
    const node_cert = X509_new() orelse return error.TlsCertBuildFailed;
    defer X509_free(node_cert);

    try initCertHeader(node_cert, node_key, "localhost", 3650);
    if (X509_set_issuer_name(node_cert, ca_subj) != 1) return error.TlsCertBuildFailed;
    try addExtension(ca_cert, node_cert, "basicConstraints", "critical,CA:FALSE");
    try addExtension(ca_cert, node_cert, "keyUsage", "critical,digitalSignature,keyEncipherment");
    try addExtension(ca_cert, node_cert, "extendedKeyUsage", "serverAuth,clientAuth");

    var san_buf: [160]u8 = undefined;
    const san_z: [:0]const u8 = if (extra_san_ip) |ip| blk: {
        if (shouldAppendExtraIp(ip)) {
            const s = std.fmt.bufPrint(san_buf[0 .. san_buf.len - 1], "DNS:localhost,IP:127.0.0.1,IP:::1,IP:{s}", .{ip}) catch return error.InvalidSanIp;
            san_buf[s.len] = 0;
            break :blk san_buf[0..s.len :0];
        }
        break :blk "DNS:localhost,IP:127.0.0.1,IP:::1";
    } else "DNS:localhost,IP:127.0.0.1,IP:::1";
    try addExtension(ca_cert, node_cert, "subjectAltName", san_z.ptr);
    try addExtension(ca_cert, node_cert, "subjectKeyIdentifier", "hash");
    try addExtension(ca_cert, node_cert, "authorityKeyIdentifier", "keyid:always");
    if (X509_sign(node_cert, ca_key, md) <= 0) return error.TlsCertBuildFailed;

    const ca_pem = try certToPemAlloc(a, ca_cert);
    errdefer a.free(ca_pem);
    const node_cert_pem = try certToPemAlloc(a, node_cert);
    errdefer a.free(node_cert_pem);
    const node_key_pem = try privateKeyToPemAlloc(a, node_key);

    return .{
        .ca_pem = ca_pem,
        .node_cert_pem = node_cert_pem,
        .node_key_pem = node_key_pem,
    };
}

test "generateLocalCaAndNodePem produces valid X.509 v3 CA + localhost/IP SAN leaf verified by OpenSSL TLS handshake" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var pems = try generateLocalCaAndNodePem(a, null);
    defer pems.deinit(a);

    try tmp.dir.writeFile(io, .{ .sub_path = "ca.pem", .data = pems.ca_pem });
    try tmp.dir.writeFile(io, .{ .sub_path = "node.pem", .data = pems.node_cert_pem });
    try tmp.dir.writeFile(io, .{ .sub_path = "node-key.pem", .data = pems.node_key_pem });

    const dir_abs = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(dir_abs);
    const ca_path = try std.fmt.allocPrintSentinel(a, "{s}/ca.pem", .{dir_abs}, 0);
    defer a.free(ca_path);
    const cert_path = try std.fmt.allocPrintSentinel(a, "{s}/node.pem", .{dir_abs}, 0);
    defer a.free(cert_path);
    const key_path = try std.fmt.allocPrintSentinel(a, "{s}/node-key.pem", .{dir_abs}, 0);
    defer a.free(key_path);

    var server_ctx = try tls.Context.server(cert_path, key_path, 64 * 1024);
    defer server_ctx.deinit();
    var client_ctx = try tls.Context.client(.{ .file = ca_path }, 64 * 1024);
    defer client_ctx.deinit();

    // Verify full TLS handshake over an in-memory socketpair for DNS ("localhost"), IPv4 ("127.0.0.1"), and IPv6 ("::1") SANs.
    for ([_][:0]const u8{ "localhost", "127.0.0.1", "::1" }) |verify_name| {
        var fds: [2]std.posix.fd_t = undefined;
        try std.testing.expectEqual(@as(c_int, 0), std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, &fds));
        defer _ = std.c.close(fds[0]);
        defer _ = std.c.close(fds[1]);

        var cli_conn = try tls.Connection.init(client_ctx, fds[0], verify_name);
        defer cli_conn.deinit();
        var srv_conn = try tls.Connection.init(server_ctx, fds[1], null);
        defer srv_conn.deinit();

        var guard: usize = 0;
        while (!cli_conn.handshaken or !srv_conn.handshaken) : (guard += 1) {
            if (guard > 64) return error.HandshakeDidNotConverge;
            if (!cli_conn.handshaken) _ = try cli_conn.handshake();
            if (!srv_conn.handshaken) _ = try srv_conn.handshake();
        }
    }

    // Hostname mismatch MUST be rejected by OpenSSL X.509 SAN verification.
    {
        var fds: [2]std.posix.fd_t = undefined;
        try std.testing.expectEqual(@as(c_int, 0), std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, &fds));
        defer _ = std.c.close(fds[0]);
        defer _ = std.c.close(fds[1]);

        var cli_conn = try tls.Connection.init(client_ctx, fds[0], "wrong-host.example");
        defer cli_conn.deinit();
        var srv_conn = try tls.Connection.init(server_ctx, fds[1], null);
        defer srv_conn.deinit();

        var saw_reject = false;
        for (0..32) |_| {
            _ = cli_conn.handshake() catch {
                saw_reject = true;
                break;
            };
            _ = srv_conn.handshake() catch {
                saw_reject = true;
                break;
            };
        }
        try std.testing.expect(saw_reject);
    }
}
