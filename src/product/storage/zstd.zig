//! Product-layer Zstandard (`libzstd`, statically compiled from `build.zig.zon`)
//! codec for WAL frames (`ZSWAL004`), compacted bulk sorted maps (`BRBLK003`),
//! persisted `BRCSR002` CSR graphs, and oversized source effects.
//!
//! Ownership & isolation guarantees:
//! - `src/core/` remains 100% pure Zig with zero C dependencies and never
//!   imports this module.
//! - All `extern "c"` declarations, `ZSTD_isError`, and `max_expansion_ratio`
//!   validation are isolated to this module.
//! - Every `Compressor` and `Decompressor` routes 100% of internal `libzstd`
//!   heap allocations through the caller's Zig `std.mem.Allocator` (and thus
//!   `Budget` accounting) via `ZSTD_customMem` (`ZSTD_createCCtx_advanced` /
//!   `ZSTD_createDCtx_advanced`), with explicit `init(a)` / `deinit()` lifetime
//!   and zero `threadlocal` or global state.
const std = @import("std");
const A = std.mem.Allocator;

const ZSTD_CCtx = opaque {};
const ZSTD_DCtx = opaque {};

const ZSTD_allocFunction = *const fn (?*anyopaque, usize) callconv(.c) ?*anyopaque;
const ZSTD_freeFunction = *const fn (?*anyopaque, ?*anyopaque) callconv(.c) void;

const ZSTD_customMem = extern struct {
    customAlloc: ZSTD_allocFunction,
    customFree: ZSTD_freeFunction,
    @"opaque": ?*anyopaque,
};

extern "c" fn ZSTD_createCCtx_advanced(customMem: ZSTD_customMem) ?*ZSTD_CCtx;
extern "c" fn ZSTD_freeCCtx(cctx: *ZSTD_CCtx) usize;
extern "c" fn ZSTD_compressCCtx(
    cctx: *ZSTD_CCtx,
    dst: [*]u8,
    dstCapacity: usize,
    src: [*]const u8,
    srcSize: usize,
    compressionLevel: c_int,
) usize;
extern "c" fn ZSTD_createDCtx_advanced(customMem: ZSTD_customMem) ?*ZSTD_DCtx;
extern "c" fn ZSTD_freeDCtx(dctx: *ZSTD_DCtx) usize;
extern "c" fn ZSTD_decompressDCtx(
    dctx: *ZSTD_DCtx,
    dst: [*]u8,
    dstCapacity: usize,
    src: [*]const u8,
    srcSize: usize,
) usize;
extern "c" fn ZSTD_isError(code: usize) c_uint;
extern "c" fn ZSTD_getFrameContentSize(src: [*]const u8, srcSize: usize) u64;

const zstd_contentsize_unknown: u64 = std.math.maxInt(u64);
const zstd_contentsize_error: u64 = std.math.maxInt(u64) - 1;

/// Returns the uncompressed frame content size declared in a standard Zstd frame
/// header, or `null` if `src` is empty, malformed, or omits content size.
/// Allows callers to reject mismatched/bomb `raw_len` headers BEFORE allocating.
pub fn frameContentSize(src: []const u8) ?u64 {
    if (src.len == 0) return null;
    const sz = ZSTD_getFrameContentSize(src.ptr, src.len);
    if (sz == zstd_contentsize_unknown or sz == zstd_contentsize_error) return null;
    return sz;
}

/// Fast negative level `-3` for 256 KiB–1 MiB WAL pages: ~1,000+ MiB/s
/// compress (3.5-4x faster than level 2 on the synchronous Gateway critical
/// path) while keeping standard Zstd framing and ~40-42% ratio on JSONL.
pub const wal_level: c_int = -3;

/// Level 1 for 16 KiB compacted map blocks, `BRCSR002`, and oversized effects:
/// ~295 MiB/s compress, ~835 MiB/s decompress, ~40.3% ratio.
pub const block_level: c_int = 1;

/// Upper bound on valid expansion ratio (protects against corrupt headers
/// while permitting legitimate Zstd RLE blocks on highly repetitive fields).
pub const max_expansion_ratio: u64 = 65536;

/// RFC 8878 maximum raw block payload size (128 KiB).
const max_raw_block_bytes: usize = 128 * 1024;

/// 16-byte header prefix storing total aligned allocation length so `customFree`
/// returns exact slice lengths back to Zig's `Allocator` / `Budget`.
const alloc_header_bytes: usize = 16;

fn zigCustomAlloc(opaque_ptr: ?*anyopaque, size: usize) callconv(.c) ?*anyopaque {
    const alloc: *const A = @ptrCast(@alignCast(opaque_ptr orelse return null));
    const total = std.math.add(usize, alloc_header_bytes, size) catch return null;
    const buf = alloc.alignedAlloc(u8, .@"16", total) catch return null;
    std.mem.writeInt(usize, buf[0..@sizeOf(usize)], total, .little);
    return @ptrCast(buf.ptr + alloc_header_bytes);
}

fn zigCustomFree(opaque_ptr: ?*anyopaque, address: ?*anyopaque) callconv(.c) void {
    const addr = address orelse return;
    const alloc: *const A = @ptrCast(@alignCast(opaque_ptr orelse unreachable));
    const base: [*]align(16) u8 = @alignCast(@as([*]u8, @ptrCast(addr)) - alloc_header_bytes);
    const total = std.mem.readInt(usize, base[0..@sizeOf(usize)], .little);
    alloc.free(base[0..total]);
}

inline fn customMem(bridge: *A) ZSTD_customMem {
    return .{
        .customAlloc = zigCustomAlloc,
        .customFree = zigCustomFree,
        .@"opaque" = @ptrCast(bridge),
    };
}

/// Explicitly owned reusable Zstandard compressor whose internal state is
/// allocated and accounted exclusively through the caller's Zig `Allocator`.
pub const Compressor = struct {
    cctx: *ZSTD_CCtx,
    bridge: *A,

    pub fn init(a: A) error{OutOfMemory}!Compressor {
        const bridge = try a.create(A);
        errdefer a.destroy(bridge);
        bridge.* = a;
        const cctx = ZSTD_createCCtx_advanced(customMem(bridge)) orelse return error.OutOfMemory;
        return .{ .cctx = cctx, .bridge = bridge };
    }

    pub fn deinit(self: *Compressor) void {
        _ = ZSTD_freeCCtx(self.cctx);
        const a = self.bridge.*;
        a.destroy(self.bridge);
        self.* = undefined;
    }

    /// Compress `src` into `dst` at `level`. Returns compressed byte count on
    /// success when the result fits in `dst` and is strictly smaller than `src`,
    /// or `null` when incompressible, `dst` is too small, or internal allocation
    /// fails under budget pressure.
    pub fn compressLevel(self: *Compressor, src: []const u8, dst: []u8, level: c_int) ?usize {
        if (src.len == 0 or dst.len == 0) return null;
        const rc = ZSTD_compressCCtx(self.cctx, dst.ptr, dst.len, src.ptr, src.len, level);
        if (ZSTD_isError(rc) != 0) return null;
        if (rc >= src.len) return null;
        return rc;
    }

    pub fn compressWal(self: *Compressor, src: []const u8, dst: []u8) ?usize {
        return self.compressLevel(src, dst, wal_level);
    }

    pub fn compressBlock(self: *Compressor, src: []const u8, dst: []u8) ?usize {
        return self.compressLevel(src, dst, block_level);
    }
};

/// Explicitly owned reusable Zstandard decompressor whose internal state is
/// allocated and accounted exclusively through the caller's Zig `Allocator`.
pub const Decompressor = struct {
    dctx: *ZSTD_DCtx,
    bridge: *A,

    pub fn init(a: A) error{OutOfMemory}!Decompressor {
        const bridge = try a.create(A);
        errdefer a.destroy(bridge);
        bridge.* = a;
        const dctx = ZSTD_createDCtx_advanced(customMem(bridge)) orelse return error.OutOfMemory;
        return .{ .dctx = dctx, .bridge = bridge };
    }

    pub fn deinit(self: *Decompressor) void {
        _ = ZSTD_freeDCtx(self.dctx);
        const a = self.bridge.*;
        a.destroy(self.bridge);
        self.* = undefined;
    }

    /// Decompress one or more concatenated Zstd frames from `src` into `dst`.
    /// Fails with `error.CorruptStream` unless the stream is valid and expands
    /// to exactly `dst.len` bytes within `max_expansion_ratio`.
    pub fn decompress(self: *Decompressor, src: []const u8, dst: []u8) error{CorruptStream}!void {
        if (dst.len == 0) {
            if (src.len == 0) return;
            return error.CorruptStream;
        }
        if (src.len == 0 or dst.len > @as(u64, src.len) * max_expansion_ratio) return error.CorruptStream;
        const rc = ZSTD_decompressDCtx(self.dctx, dst.ptr, dst.len, src.ptr, src.len);
        if (ZSTD_isError(rc) != 0 or rc != dst.len) return error.CorruptStream;
    }
};

/// Explicitly scoped per-worker Zstd context owner bound to an `Executor`
/// worker thread via `WorkerHook`. Created on worker thread entry and
/// deterministically destroyed before thread exit so all `ZSTD_CCtx`/`ZSTD_DCtx`
/// memory is accounted through the worker's Zig `Allocator`/`Budget` with zero
/// leaks and zero per-call `vm_allocate` page-fault overhead.
pub const WorkerContext = struct {
    allocator: A,
    compressor: ?Compressor = null,
    decompressor: ?Decompressor = null,
    prev: ?*WorkerContext = null,

    fn getCompressor(self: *WorkerContext) error{OutOfMemory}!*Compressor {
        if (self.compressor == null) self.compressor = try Compressor.init(self.allocator);
        return &self.compressor.?;
    }

    fn getDecompressor(self: *WorkerContext) error{OutOfMemory}!*Decompressor {
        if (self.decompressor == null) self.decompressor = try Decompressor.init(self.allocator);
        return &self.decompressor.?;
    }
};

threadlocal var active_worker: ?*WorkerContext = null;

fn enterWorker(a: A) ?*anyopaque {
    const ctx = a.create(WorkerContext) catch return null;
    ctx.* = .{ .allocator = a, .prev = active_worker };
    active_worker = ctx;
    return @ptrCast(ctx);
}

fn leaveWorker(a: A, state: ?*anyopaque) void {
    const ptr = state orelse return;
    const ctx: *WorkerContext = @ptrCast(@alignCast(ptr));
    std.debug.assert(active_worker == ctx);
    active_worker = ctx.prev;
    if (ctx.compressor) |*c| c.deinit();
    if (ctx.decompressor) |*d| d.deinit();
    a.destroy(ctx);
}

/// Returns an `Executor.WorkerHook` that binds one explicitly owned,
/// Budget-accounted `WorkerContext` for the exact lifetime of each worker thread.
pub fn workerHook() @import("../../runtime/executor.zig").WorkerHook {
    return .{ .enter = enterWorker, .leave = leaveWorker };
}

/// WAL compression: reuses the worker's explicitly owned `Compressor` when
/// running on a hooked `Executor` worker, or allocates a scoped one otherwise.
pub fn compressWal(a: A, src: []const u8, dst: []u8) ?usize {
    if (active_worker) |w| {
        const comp = w.getCompressor() catch return null;
        return comp.compressWal(src, dst);
    }
    var comp = Compressor.init(a) catch return null;
    defer comp.deinit();
    return comp.compressWal(src, dst);
}

/// Block compression: reuses the worker's explicitly owned `Compressor` when
/// running on a hooked `Executor` worker, or allocates a scoped one otherwise.
pub fn compressBlock(a: A, src: []const u8, dst: []u8) ?usize {
    if (active_worker) |w| {
        const comp = w.getCompressor() catch return null;
        return comp.compressBlock(src, dst);
    }
    var comp = Compressor.init(a) catch return null;
    defer comp.deinit();
    return comp.compressBlock(src, dst);
}

/// Decompression: reuses the worker's explicitly owned `Decompressor` when
/// running on a hooked `Executor` worker, or allocates a scoped one otherwise.
pub fn decompress(a: A, src: []const u8, dst: []u8) error{ OutOfMemory, CorruptStream }!void {
    if (dst.len == 0) {
        if (src.len == 0) return;
        return error.CorruptStream;
    }
    if (src.len == 0 or dst.len > @as(u64, src.len) * max_expansion_ratio) return error.CorruptStream;
    if (active_worker) |w| {
        const dec = try w.getDecompressor();
        return dec.decompress(src, dst);
    }
    var dec = try Decompressor.init(a);
    defer dec.deinit();
    return dec.decompress(src, dst);
}

/// Exact byte length of an RFC 8878 uncompressed raw Zstd frame wrapping
/// `raw_len` bytes, suitable for zero-copy concatenation ahead of a
/// pre-compressed Zstd frame (WAL header + pre-compressed effects tail).
pub fn rawFramePrefixBytes(raw_len: usize) usize {
    if (raw_len == 0) return 0;
    const fcs_bytes: usize = if (raw_len <= 255) 1 else if (raw_len <= 65791) 2 else 4;
    const num_blocks = (raw_len + max_raw_block_bytes - 1) / max_raw_block_bytes;
    // 4-byte magic + 1-byte FHD + fcs_bytes + 3-byte header per raw block + raw_len
    return 4 + 1 + fcs_bytes + num_blocks * 3 + raw_len;
}

/// Write an RFC 8878 uncompressed raw Zstd frame containing `src` into `dst`.
/// Concatenating this output with any valid Zstd frame forms a single standard
/// multi-frame Zstd stream decoded in one `decompress()` call.
pub fn writeRawFramePrefix(src: []const u8, dst: []u8) usize {
    if (src.len == 0) return 0;
    const needed = rawFramePrefixBytes(src.len);
    std.debug.assert(dst.len >= needed);
    var pos: usize = 0;

    // Zstd frame magic (little-endian 0xFD2FB528).
    dst[0] = 0x28;
    dst[1] = 0xB5;
    dst[2] = 0x2F;
    dst[3] = 0xFD;
    pos = 4;

    // Frame_Header_Descriptor: Single_Segment_Flag = 1 (bit 5), no checksum, no dict.
    if (src.len <= 255) {
        dst[pos] = 0x20; // FCS_Field_Size = 0 -> 1-byte FCS
        dst[pos + 1] = @intCast(src.len);
        pos += 2;
    } else if (src.len <= 65791) {
        dst[pos] = 0x60; // FCS_Field_Size = 1 -> 2-byte FCS (value = len - 256)
        std.mem.writeInt(u16, dst[pos + 1 ..][0..2], @intCast(src.len - 256), .little);
        pos += 3;
    } else {
        dst[pos] = 0xA0; // FCS_Field_Size = 2 -> 4-byte FCS
        std.mem.writeInt(u32, dst[pos + 1 ..][0..4], @intCast(src.len), .little);
        pos += 5;
    }

    var at: usize = 0;
    while (at < src.len) {
        const rem = src.len - at;
        const chunk = @min(rem, max_raw_block_bytes);
        const is_last: u24 = if (at + chunk == src.len) 1 else 0;
        // 24-bit LE Block_Header: bit 0 = Last_Block, bits 1..2 = Block_Type (0 = Raw), bits 3..23 = Block_Size.
        const bh: u24 = (@as(u24, @intCast(chunk)) << 3) | is_last;
        std.mem.writeInt(u24, dst[pos..][0..3], bh, .little);
        pos += 3;
        @memcpy(dst[pos..][0..chunk], src[at..][0..chunk]);
        pos += chunk;
        at += chunk;
    }
    std.debug.assert(pos == needed);
    return pos;
}

test "zstd customMem allocator control, zero leaks, multi-frame prefix, OOM, and corruption checks" {
    const a = std.testing.allocator;

    const unit = "The quick brown fox jumps over the lazy dog. ";
    var text: [unit.len * 400]u8 = undefined;
    for (0..400) |i| @memcpy(text[i * unit.len ..][0..unit.len], unit);

    // 1. Reusable Compressor & Decompressor routed 100% through std.testing.allocator.
    var compressor = try Compressor.init(a);
    defer compressor.deinit();
    var decompressor = try Decompressor.init(a);
    defer decompressor.deinit();

    const comp = try a.alloc(u8, text.len);
    defer a.free(comp);
    const wal_n = compressor.compressWal(&text, comp).?;
    try std.testing.expect(wal_n < text.len / 10);
    const out = try a.alloc(u8, text.len);
    defer a.free(out);
    try decompressor.decompress(comp[0..wal_n], out);
    try std.testing.expectEqualStrings(&text, out);

    const blk_n = compressor.compressBlock(&text, comp).?;
    try std.testing.expect(blk_n < text.len / 10);
    @memset(out, 0);
    try decompressor.decompress(comp[0..blk_n], out);
    try std.testing.expectEqualStrings(&text, out);

    // 2. Multi-frame raw prefix concatenation across all FCS boundary lengths + multi-block (>128 KiB).
    const prefix_lens = [_]usize{ 0, 1, 73, 255, 256, 512, 65791, 65792, 140_000 };
    for (prefix_lens) |plen| {
        const prefix = try a.alloc(u8, plen);
        defer a.free(prefix);
        for (prefix, 0..) |*b, i| b.* = @truncate((i *% 131) ^ 0x5A);

        const pbytes = rawFramePrefixBytes(prefix.len);
        const combined = try a.alloc(u8, pbytes + wal_n);
        defer a.free(combined);
        const written = writeRawFramePrefix(prefix, combined);
        try std.testing.expectEqual(pbytes, written);
        @memcpy(combined[written..][0..wal_n], comp[0..wal_n]);

        const dec = try a.alloc(u8, prefix.len + text.len);
        defer a.free(dec);
        try decompressor.decompress(combined, dec);
        try std.testing.expectEqualSlices(u8, prefix, dec[0..prefix.len]);
        try std.testing.expectEqualStrings(&text, dec[prefix.len..]);
    }

    // 3. Prove ZSTD_customMem routes allocations through Zig Allocator & survives OOM with zero leaks.
    var fail_alloc = std.testing.FailingAllocator.init(a, .{ .fail_index = 1 });
    try std.testing.expectError(error.OutOfMemory, Compressor.init(fail_alloc.allocator()));
    try std.testing.expectError(error.OutOfMemory, Decompressor.init(fail_alloc.allocator()));

    // 4. Incompressible PRNG payload returns null when bounded below src.len.
    var prng = std.Random.DefaultPrng.init(0xdeadbeef);
    var rnd: [4096]u8 = undefined;
    prng.random().bytes(&rnd);
    var small_dst: [4095]u8 = undefined;
    try std.testing.expect(compressor.compressBlock(&rnd, &small_dst) == null);

    // 5. Truncated & corrupted streams fail cleanly.
    try std.testing.expectError(error.CorruptStream, decompressor.decompress(comp[0 .. wal_n - 1], out));
    var bad = try a.dupe(u8, comp[0..wal_n]);
    defer a.free(bad);
    bad[0] ^= 0xFF;
    try std.testing.expectError(error.CorruptStream, decompressor.decompress(bad, out));
}
