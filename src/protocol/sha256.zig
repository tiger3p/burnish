//! Project-wide hardware-accelerated SHA-256 wrapper.
//! - On macOS (`link_libc`), uses Apple's frozen libSystem CommonCrypto
//!   `CC_SHA256` / `CC_SHA256_*` ABI (ARMv8 hardware `sha256h`).
//! - On Linux (`link_libc`), uses OpenSSL 3 `libcrypto`'s stack-allocated POD
//!   `SHA256_CTX` (`SHA256_Init` / `SHA256_Update` / `SHA256_Final`), which
//!   dispatches at runtime via HWCAP/CPUID to ARMv8 Crypto (`sha256h`) and
//!   x86_64 SHA-NI / AVX2 assembly even in portable `-mcpu=baseline` builds
//!   while preserving zero heap allocation and value-copyable streaming state
//!   (4x faster than per-call `EVP_Digest`/`SHA256()` on small routing keys).
//! - Everywhere else (or pure-Zig `!link_libc` builds), falls back to Zig's
//!   `std.crypto.hash.sha2.Sha256`.
const std = @import("std");
const builtin = @import("builtin");

const StdSha256 = std.crypto.hash.sha2.Sha256;

pub const Backend = enum { common_crypto, openssl, pure_zig };
const use_common_crypto = builtin.os.tag == .macos and builtin.link_libc;
const use_openssl_crypto = builtin.os.tag == .linux and builtin.link_libc;
pub const backend: Backend = if (use_common_crypto) .common_crypto else if (use_openssl_crypto) .openssl else .pure_zig;

const CC_SHA256_CTX = extern struct {
    count: [2]u32,
    hash: [8]u32,
    wbuf: [16]u32,
};

extern "c" fn CC_SHA256(data: ?*const anyopaque, len: u32, md: [*]u8) [*]u8;
extern "c" fn CC_SHA256_Init(c: *CC_SHA256_CTX) c_int;
extern "c" fn CC_SHA256_Update(c: *CC_SHA256_CTX, data: ?*const anyopaque, len: u32) c_int;
extern "c" fn CC_SHA256_Final(md: [*]u8, c: *CC_SHA256_CTX) c_int;

/// Matches `<openssl/sha.h>` `SHA256_CTX` on LP64 Linux (`aarch64` & `x86_64`):
/// flat 112-byte value struct with zero internal pointers so copying a `Sha256`
/// preserves independent streaming state without heap allocation or `deinit`.
const OPENSSL_SHA256_CTX = extern struct {
    h: [8]c_uint,
    nl: c_uint,
    nh: c_uint,
    data: [16]c_uint,
    num: c_uint,
    md_len: c_uint,
};

comptime {
    if (use_openssl_crypto) {
        std.debug.assert(@sizeOf(OPENSSL_SHA256_CTX) == 112);
    }
}

extern "crypto" fn SHA256_Init(c: *OPENSSL_SHA256_CTX) c_int;
extern "crypto" fn SHA256_Update(c: *OPENSSL_SHA256_CTX, data: ?*const anyopaque, len: usize) c_int;
extern "crypto" fn SHA256_Final(md: [*]u8, c: *OPENSSL_SHA256_CTX) c_int;

pub const Sha256 = if (use_common_crypto) struct {
    pub const digest_length = 32;
    pub const block_length = 64;
    pub const Options = struct {};

    ctx: CC_SHA256_CTX = std.mem.zeroes(CC_SHA256_CTX),
    buf: [128]u8 = undefined,
    buf_len: u8 = 0,
    initialized: bool = false,

    pub fn init(_: Options) @This() {
        return .{};
    }

    fn ensureInit(self: *@This()) void {
        if (!self.initialized) {
            if (CC_SHA256_Init(&self.ctx) != 1) @panic("CommonCrypto CC_SHA256_Init failed");
            self.initialized = true;
        }
    }

    fn ccUpdate(ctx: *CC_SHA256_CTX, b: []const u8) void {
        const chunk_max: usize = 1 << 30;
        var at: usize = 0;
        while (at < b.len) {
            const n = @min(chunk_max, b.len - at);
            if (CC_SHA256_Update(ctx, b.ptr + at, @intCast(n)) != 1) @panic("CommonCrypto CC_SHA256_Update failed");
            at += n;
        }
    }

    inline fn flushBuf(self: *@This()) void {
        if (self.buf_len != 0) {
            self.ensureInit();
            ccUpdate(&self.ctx, self.buf[0..self.buf_len]);
            self.buf_len = 0;
        }
    }

    pub inline fn update(self: *@This(), b: []const u8) void {
        if (b.len == 0) return;
        const used: usize = self.buf_len;
        if (b.len <= self.buf.len - used) {
            @memcpy(self.buf[used..][0..b.len], b);
            self.buf_len = @intCast(used + b.len);
            return;
        }
        self.flushBuf();
        if (b.len < self.buf.len) {
            @memcpy(self.buf[0..b.len], b);
            self.buf_len = @intCast(b.len);
            return;
        }
        self.ensureInit();
        ccUpdate(&self.ctx, b);
    }

    pub fn final(self: *@This(), out: *[digest_length]u8) void {
        if (!self.initialized) {
            _ = CC_SHA256(&self.buf, self.buf_len, out);
            self.buf_len = 0;
            return;
        }
        self.flushBuf();
        if (CC_SHA256_Final(out, &self.ctx) != 1) @panic("CommonCrypto CC_SHA256_Final failed");
    }

    pub fn finalResult(self: *@This()) [digest_length]u8 {
        var out: [digest_length]u8 = undefined;
        self.final(&out);
        return out;
    }

    pub fn hash(b: []const u8, out: *[digest_length]u8, _: Options) void {
        if (b.len <= (1 << 30)) {
            _ = CC_SHA256(b.ptr, @intCast(b.len), out);
            return;
        }
        var ctx: CC_SHA256_CTX = undefined;
        if (CC_SHA256_Init(&ctx) != 1) @panic("CommonCrypto CC_SHA256_Init failed");
        ccUpdate(&ctx, b);
        if (CC_SHA256_Final(out, &ctx) != 1) @panic("CommonCrypto CC_SHA256_Final failed");
    }
} else if (use_openssl_crypto) struct {
    pub const digest_length = 32;
    pub const block_length = 64;
    pub const Options = struct {};

    ctx: OPENSSL_SHA256_CTX = std.mem.zeroes(OPENSSL_SHA256_CTX),
    buf: [128]u8 = undefined,
    buf_len: u8 = 0,
    initialized: bool = false,

    pub fn init(_: Options) @This() {
        return .{};
    }

    fn ensureInit(self: *@This()) void {
        if (!self.initialized) {
            if (SHA256_Init(&self.ctx) != 1) @panic("OpenSSL SHA256_Init failed");
            self.initialized = true;
        }
    }

    inline fn osslUpdate(ctx: *OPENSSL_SHA256_CTX, b: []const u8) void {
        if (b.len == 0) return;
        if (SHA256_Update(ctx, b.ptr, b.len) != 1) @panic("OpenSSL SHA256_Update failed");
    }

    inline fn flushBuf(self: *@This()) void {
        if (self.buf_len != 0) {
            self.ensureInit();
            osslUpdate(&self.ctx, self.buf[0..self.buf_len]);
            self.buf_len = 0;
        }
    }

    pub inline fn update(self: *@This(), b: []const u8) void {
        if (b.len == 0) return;
        const used: usize = self.buf_len;
        if (b.len <= self.buf.len - used) {
            @memcpy(self.buf[used..][0..b.len], b);
            self.buf_len = @intCast(used + b.len);
            return;
        }
        self.flushBuf();
        if (b.len < self.buf.len) {
            @memcpy(self.buf[0..b.len], b);
            self.buf_len = @intCast(b.len);
            return;
        }
        self.ensureInit();
        osslUpdate(&self.ctx, b);
    }

    pub fn final(self: *@This(), out: *[digest_length]u8) void {
        if (!self.initialized) {
            var ctx: OPENSSL_SHA256_CTX = undefined;
            if (SHA256_Init(&ctx) != 1) @panic("OpenSSL SHA256_Init failed");
            if (self.buf_len != 0) {
                if (SHA256_Update(&ctx, &self.buf, self.buf_len) != 1) @panic("OpenSSL SHA256_Update failed");
            }
            if (SHA256_Final(out, &ctx) != 1) @panic("OpenSSL SHA256_Final failed");
            self.buf_len = 0;
            return;
        }
        self.flushBuf();
        if (SHA256_Final(out, &self.ctx) != 1) @panic("OpenSSL SHA256_Final failed");
    }

    pub fn finalResult(self: *@This()) [digest_length]u8 {
        var out: [digest_length]u8 = undefined;
        self.final(&out);
        return out;
    }

    pub fn hash(b: []const u8, out: *[digest_length]u8, _: Options) void {
        var ctx: OPENSSL_SHA256_CTX = undefined;
        if (SHA256_Init(&ctx) != 1) @panic("OpenSSL SHA256_Init failed");
        osslUpdate(&ctx, b);
        if (SHA256_Final(out, &ctx) != 1) @panic("OpenSSL SHA256_Final failed");
    }
} else StdSha256;

test "hardware SHA-256 matches std.crypto across empty, single-shot, streaming, large, and copied contexts" {
    if (builtin.os.tag == .macos and builtin.link_libc) {
        try std.testing.expectEqual(Backend.common_crypto, backend);
    } else if (builtin.os.tag == .linux and builtin.link_libc) {
        try std.testing.expectEqual(Backend.openssl, backend);
    } else {
        try std.testing.expectEqual(Backend.pure_zig, backend);
    }

    var data: [65536]u8 = undefined;
    var prng = std.Random.DefaultPrng.init(0x51a256_2026);
    prng.random().bytes(&data);

    for ([_]usize{ 0, 1, 3, 55, 56, 63, 64, 65, 127, 128, 129, 1000, 4096, 65536 }) |len| {
        var expected: [32]u8 = undefined;
        var actual: [32]u8 = undefined;
        StdSha256.hash(data[0..len], &expected, .{});
        Sha256.hash(data[0..len], &actual, .{});
        try std.testing.expectEqualSlices(u8, &expected, &actual);

        var s_std = StdSha256.init(.{});
        var s_hw = Sha256.init(.{});
        var at: usize = 0;
        var step: usize = 1;
        while (at < len) {
            const n = @min(step, len - at);
            s_std.update(data[at..][0..n]);
            s_hw.update(data[at..][0..n]);
            at += n;
            step = (step * 7) % 131 + 1;
        }
        // Verify value-copying preserves independent streaming state (used by journal/index.zig).
        var copy_std = s_std;
        var copy_hw = s_hw;
        try std.testing.expectEqualSlices(u8, &copy_std.finalResult(), &copy_hw.finalResult());
        s_std.update("tail");
        s_hw.update("tail");
        try std.testing.expectEqualSlices(u8, &s_std.finalResult(), &s_hw.finalResult());
    }
}
