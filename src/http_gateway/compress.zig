//! RFC 9110 `Accept-Encoding` content negotiation and `zstd` / `gzip` response
//! compression for `burnish-http` (`ZS-293`).
//!
//! Boundary & Memory Invariants:
//! - Depends ONLY on `std` and the statically linked `libzstd` C symbols (reusable
//!   per-thread `ZSTD_CCtx` via `ZSTD_createCCtx`/`ZSTD_freeCCtx`; compressed output
//!   buffers are allocated through the caller's Zig `Allocator`).
//! - Never stack-allocates `std.compress.flate.Compress` (`~224 KiB`) and always
//!   initializes `Writer.Allocating` with capacity `>= 64` (`> 8`, satisfying
//!   Zig 0.18 `flate.Compress.init` assertions).
//! - Never inflates responses: if compressed output is `>= plain.len`, returns
//!   `null` so the caller serves `identity` representation.
const std = @import("std");
const A = std.mem.Allocator;
const flate = std.compress.flate;

pub const default_min_compress_bytes: usize = 256;

pub const Encoding = enum {
    identity,
    gzip,
    zstd,

    pub fn headerValue(self: Encoding) ?[]const u8 {
        return switch (self) {
            .identity => null,
            .gzip => "gzip",
            .zstd => "zstd",
        };
    }
};

pub const Negotiated = union(enum) {
    ok: Encoding,
    not_acceptable,
};

// -----------------------------------------------------------------------------
// Narrow `libzstd` FFI isolated to this module (reusable per-thread `ZSTD_CCtx`)
// -----------------------------------------------------------------------------
const ZSTD_CCtx = opaque {};

extern "c" fn ZSTD_createCCtx() ?*ZSTD_CCtx;
extern "c" fn ZSTD_freeCCtx(cctx: ?*ZSTD_CCtx) usize;
extern "c" fn ZSTD_compressCCtx(cctx: *ZSTD_CCtx, dst: [*]u8, dstCapacity: usize, src: [*]const u8, srcSize: usize, compressionLevel: c_int) usize;
extern "c" fn ZSTD_isError(code: usize) c_uint;
extern "c" fn ZSTD_decompress(dst: [*]u8, dstCapacity: usize, src: [*]const u8, compressedSize: usize) usize;

threadlocal var tls_zstd_cctx: ?*ZSTD_CCtx = null;
var zstd_cctx_creations: std.atomic.Value(u64) = .init(0);

/// Release this thread's cached `ZSTD_CCtx` (called on HTTP worker exit and in tests).
pub fn releaseThreadLocal() void {
    if (tls_zstd_cctx) |cctx| {
        _ = ZSTD_freeCCtx(cctx);
        tls_zstd_cctx = null;
    }
}

fn acquireThreadCctx() !*ZSTD_CCtx {
    if (tls_zstd_cctx) |cctx| return cctx;
    const cctx = ZSTD_createCCtx() orelse return error.OutOfMemory;
    _ = zstd_cctx_creations.fetchAdd(1, .monotonic);
    tls_zstd_cctx = cctx;
    return cctx;
}

/// Parse RFC 9110 §12.4.2 quality value `qvalue = ( "0" [ "." 0*3DIGIT ] ) / ( "1" [ "." 0*3("0") ] )`
/// into integer milli-units `0..1000`.
fn parseQValue(raw: []const u8) ?u16 {
    if (raw.len == 0 or raw.len > 5) return null;
    if (raw[0] == '0') {
        if (raw.len == 1) return 0;
        if (raw[1] != '.') return null;
        const frac = raw[2..];
        if (frac.len > 3) return null;
        var val: u16 = 0;
        var mult: u16 = 100;
        for (frac) |ch| {
            if (ch < '0' or ch > '9') return null;
            val += @as(u16, ch - '0') * mult;
            mult /= 10;
        }
        return val;
    }
    if (raw[0] == '1') {
        if (raw.len == 1) return 1000;
        if (raw[1] != '.') return null;
        const frac = raw[2..];
        if (frac.len > 3) return null;
        for (frac) |ch| {
            if (ch != '0') return null;
        }
        return 1000;
    }
    return null;
}

pub const AcceptWeights = struct {
    saw_any: bool = false,
    explicit_zstd: ?u16 = null,
    explicit_gzip: ?u16 = null,
    explicit_identity: ?u16 = null,
    wildcard_q: ?u16 = null,

    pub fn addHeader(self: *AcceptWeights, raw_hdr: []const u8) void {
        const hdr = std.mem.trim(u8, raw_hdr, " \t");
        if (hdr.len == 0) return;
        self.saw_any = true;

        var items = std.mem.splitScalar(u8, hdr, ',');
        while (items.next()) |raw_item| {
            const item = std.mem.trim(u8, raw_item, " \t");
            if (item.len == 0) continue;

            var parts = std.mem.splitScalar(u8, item, ';');
            const coding = std.mem.trim(u8, parts.next() orelse continue, " \t");
            if (coding.len == 0) continue;

            var q: u16 = 1000;
            var valid = true;
            while (parts.next()) |param_raw| {
                const param = std.mem.trim(u8, param_raw, " \t");
                if (param.len == 0) continue;
                const eq = std.mem.indexOfScalar(u8, param, '=') orelse {
                    valid = false;
                    break;
                };
                const pname = std.mem.trim(u8, param[0..eq], " \t");
                const pval = std.mem.trim(u8, param[eq + 1 ..], " \t");
                if (std.ascii.eqlIgnoreCase(pname, "q")) {
                    q = parseQValue(pval) orelse {
                        valid = false;
                        break;
                    };
                }
            }
            if (!valid) continue;

            if (std.mem.eql(u8, coding, "*")) {
                self.wildcard_q = if (self.wildcard_q) |prev| @max(prev, q) else q;
            } else if (std.ascii.eqlIgnoreCase(coding, "zstd")) {
                self.explicit_zstd = if (self.explicit_zstd) |prev| @max(prev, q) else q;
            } else if (std.ascii.eqlIgnoreCase(coding, "gzip") or std.ascii.eqlIgnoreCase(coding, "x-gzip")) {
                self.explicit_gzip = if (self.explicit_gzip) |prev| @max(prev, q) else q;
            } else if (std.ascii.eqlIgnoreCase(coding, "identity")) {
                self.explicit_identity = if (self.explicit_identity) |prev| @max(prev, q) else q;
            }
        }
    }

    pub fn resolve(self: AcceptWeights) Negotiated {
        if (!self.saw_any) return .{ .ok = .identity };
        const q_zstd: u16 = self.explicit_zstd orelse self.wildcard_q orelse 0;
        const q_gzip: u16 = self.explicit_gzip orelse self.wildcard_q orelse 0;
        const q_identity: u16 = self.explicit_identity orelse self.wildcard_q orelse 1;

        if (q_zstd == 0 and q_gzip == 0 and q_identity == 0) {
            return .not_acceptable;
        }
        if (q_zstd > 0 and q_zstd >= q_gzip and q_zstd >= q_identity) {
            return .{ .ok = .zstd };
        }
        if (q_gzip > 0 and q_gzip >= q_identity) {
            return .{ .ok = .gzip };
        }
        if (q_identity > 0) {
            return .{ .ok = .identity };
        }
        return .not_acceptable;
    }
};

/// Compress `plain` using `enc` when `plain.len >= min_bytes`.
/// Returns `null` if `enc == .identity`, `plain.len < min_bytes`, or compressed
/// output is not strictly smaller than `plain.len`.
pub fn compressBody(a: A, enc: Encoding, plain: []const u8, min_bytes: usize) !?[]u8 {
    if (enc == .identity or plain.len < min_bytes) return null;
    return switch (enc) {
        .identity => null,
        .zstd => compressZstd(a, plain),
        .gzip => compressGzip(a, plain),
    };
}

fn compressZstd(a: A, plain: []const u8) !?[]u8 {
    if (plain.len <= 1) return null;
    const cctx = try acquireThreadCctx();

    // Only strictly smaller outputs are kept, so allocating `plain.len - 1` avoids
    // `ZSTD_compressBound` over-allocation and fails fast when uncompressible.
    const cap = plain.len - 1;
    const buf = try a.alloc(u8, cap);
    errdefer a.free(buf);

    const written = ZSTD_compressCCtx(cctx, buf.ptr, buf.len, plain.ptr, plain.len, 1);
    if (ZSTD_isError(written) != 0 or written >= plain.len) {
        a.free(buf);
        return null;
    }
    if (written == cap) return buf;
    return try a.realloc(buf, written);
}

fn compressGzip(a: A, plain: []const u8) !?[]u8 {
    const window = try a.alloc(u8, flate.max_window_len);
    defer a.free(window);

    // `flate.Compress.init` asserts `output.buffer.len > 8`; allocate >= 64 bytes upfront.
    var out = try std.Io.Writer.Allocating.initCapacity(a, @max(@min(plain.len / 2, 16 * 1024), 64));
    errdefer out.deinit();

    // `flate.Compress` is ~224 KiB: heap-allocate so worker stack usage stays tiny.
    const comp = try a.create(flate.Compress);
    defer a.destroy(comp);

    comp.* = try flate.Compress.init(&out.writer, window, .gzip, .level_1);
    try comp.writer.writeAll(plain);
    try comp.finish();

    const compressed = out.written();
    if (compressed.len >= plain.len) {
        out.deinit();
        return null;
    }
    return try out.toOwnedSlice();
}

test "GA-HTTP-1 Accept-Encoding negotiation and zstd/gzip lossless roundtrip" {
    const a = std.testing.allocator;
    const eval = struct {
        fn call(ae: ?[]const u8) Negotiated {
            var w = AcceptWeights{};
            if (ae) |h| w.addHeader(h);
            return w.resolve();
        }
    }.call;

    try std.testing.expectEqual(Negotiated{ .ok = .identity }, eval(null));
    try std.testing.expectEqual(Negotiated{ .ok = .identity }, eval(""));
    try std.testing.expectEqual(Negotiated{ .ok = .zstd }, eval("gzip, deflate, zstd"));
    try std.testing.expectEqual(Negotiated{ .ok = .gzip }, eval("gzip;q=0.9, zstd;q=0.5"));
    try std.testing.expectEqual(Negotiated{ .ok = .zstd }, eval("*;q=0.8"));
    try std.testing.expectEqual(Negotiated{ .ok = .gzip }, eval("zstd;q=0, gzip;q=0.8"));
    try std.testing.expectEqual(Negotiated{ .ok = .identity }, eval("zstd;q=0, gzip;q=0"));
    try std.testing.expectEqual(Negotiated.not_acceptable, eval("identity;q=0"));
    try std.testing.expectEqual(Negotiated.not_acceptable, eval("*;q=0"));
    try std.testing.expectEqual(Negotiated{ .ok = .gzip }, eval("*;q=0, gzip;q=0.5"));

    // Below threshold returns null.
    try std.testing.expectEqual(@as(?[]u8, null), try compressBody(a, .zstd, "tiny", 256));
    try std.testing.expectEqual(@as(?[]u8, null), try compressBody(a, .gzip, "tiny", 256));

    // Compressible JSON payload roundtrips identically under both `zstd` and `gzip`.
    var sample_w: std.Io.Writer.Allocating = .init(a);
    defer sample_w.deinit();
    try sample_w.writer.writeAll("{\"hits\":[");
    for (0..40) |idx| {
        if (idx > 0) try sample_w.writer.writeByte(',');
        try sample_w.writer.print("{{\"kind\":\"article\",\"key\":\"doc-{d}\",\"score\":1.25}}", .{idx});
    }
    try sample_w.writer.writeAll("]}\n");
    const sample = sample_w.written();
    try std.testing.expect(sample.len > 1500);

    // 1. zstd roundtrip + thread-local CCtx reuse across calls
    {
        releaseThreadLocal();
        defer releaseThreadLocal();
        const before_creations = zstd_cctx_creations.load(.monotonic);
        for (0..8) |_| {
            const z_bytes = (try compressBody(a, .zstd, sample, 256)).?;
            defer a.free(z_bytes);
            try std.testing.expect(z_bytes.len < sample.len);
            const restored = try a.alloc(u8, sample.len);
            defer a.free(restored);
            const dec_n = ZSTD_decompress(restored.ptr, restored.len, z_bytes.ptr, z_bytes.len);
            try std.testing.expectEqual(sample.len, dec_n);
            try std.testing.expectEqualStrings(sample, restored);
        }
        try std.testing.expectEqual(before_creations + 1, zstd_cctx_creations.load(.monotonic));
    }

    // 2. gzip roundtrip
    {
        const gz_bytes = (try compressBody(a, .gzip, sample, 256)).?;
        defer a.free(gz_bytes);
        try std.testing.expect(gz_bytes.len < sample.len);
        try std.testing.expectEqual(@as(u8, 0x1f), gz_bytes[0]);
        try std.testing.expectEqual(@as(u8, 0x8b), gz_bytes[1]);

        const win = try a.alloc(u8, flate.max_window_len);
        defer a.free(win);
        var fixed_in = std.Io.Reader.fixed(gz_bytes);
        var dec = flate.Decompress.init(&fixed_in, .gzip, win);
        var restored: std.Io.Writer.Allocating = .init(a);
        defer restored.deinit();
        _ = try dec.reader.streamRemaining(&restored.writer);
        try std.testing.expectEqualStrings(sample, restored.written());
    }
}
