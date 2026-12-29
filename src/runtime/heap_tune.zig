//! Process-level libc heap tuning and reclamation (`ZS-290`, `ZS-352`).
//!
//! - `processAllocator()` routes small/medium allocations (`< 1 MiB`) to `std.heap.c_allocator`
//!   (zero syscall/TLB-shootdown overhead on query and ingest hot paths) and large allocations
//!   (`>= 1 MiB`, page-aligned) directly to `std.heap.page_allocator` (`mmap`/`munmap`), ensuring
//!   bulk JSON arenas, large HTTP bodies, and HNSW build slabs return physical RAM to the OS
//!   immediately upon `free()` on both macOS (bypassing xzone `Malloc Large` cache) and
//!   Linux (avoiding ptmalloc2 arena retention).
//! - On Linux glibc (`ptmalloc2`), `configureProcessAllocator()` + rate-limited
//!   `trimProcessHeap()` additionally bound small-arena fragmentation via `mallopt` and
//!   `malloc_trim(0)`.
//!
//! This module stays strictly outside `src/core/` (pure Zig boundary intact).
const std = @import("std");
const builtin = @import("builtin");

pub const supported = builtin.os.tag == .linux and builtin.abi.isGnu() and builtin.link_libc;

// Stable glibc `<malloc.h>` option codes.
const M_TRIM_THRESHOLD: c_int = -1;
const M_MMAP_THRESHOLD: c_int = -3;

// Route allocations >= 1 MiB directly through `page_allocator` (`mmap`/`munmap`) so
// transient bulk/indexing slabs return immediately to the OS without inflicting per-query
// mmap/munmap TLB shootdowns on smaller hot-path buffers.
pub const large_mmap_threshold: usize = 1024 * 1024;
pub const mmap_threshold_bytes: c_int = 128 * 1024;
pub const trim_threshold_bytes: c_int = 128 * 1024;

// Rate-limit opportunistic `malloc_trim(0)` at concurrent shard checkpoint / bulk
// flush boundaries to avoid global glibc arena-list lock contention.
pub const min_trim_interval_ns: i64 = 1 * std.time.ns_per_s;
var last_trim_ns: std.atomic.Value(i64) = .init(0);

const glibc = if (supported) struct {
    extern "c" fn mallopt(param: c_int, value: c_int) c_int;
    extern "c" fn malloc_trim(pad: usize) c_int;
} else struct {};

inline fn isLargePageAlloc(len: usize, alignment: std.mem.Alignment) bool {
    return len >= large_mmap_threshold and alignment.toByteUnits() <= std.heap.pageSize();
}

fn reclaimAlloc(_: *anyopaque, n: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
    if (isLargePageAlloc(n, alignment)) return std.heap.page_allocator.rawAlloc(n, alignment, ret_addr);
    return std.heap.c_allocator.rawAlloc(n, alignment, ret_addr);
}

fn reclaimResize(_: *anyopaque, bytes: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
    const old_large = isLargePageAlloc(bytes.len, alignment);
    const new_large = isLargePageAlloc(new_len, alignment);
    if (old_large != new_large) return false;
    return if (old_large)
        std.heap.page_allocator.rawResize(bytes, alignment, new_len, ret_addr)
    else
        std.heap.c_allocator.rawResize(bytes, alignment, new_len, ret_addr);
}

fn reclaimRemap(_: *anyopaque, bytes: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
    const old_large = isLargePageAlloc(bytes.len, alignment);
    const new_large = isLargePageAlloc(new_len, alignment);
    if (old_large != new_large) return null;
    return if (old_large)
        std.heap.page_allocator.rawRemap(bytes, alignment, new_len, ret_addr)
    else
        std.heap.c_allocator.rawRemap(bytes, alignment, new_len, ret_addr);
}

fn reclaimFree(_: *anyopaque, bytes: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
    if (isLargePageAlloc(bytes.len, alignment)) {
        std.heap.page_allocator.rawFree(bytes, alignment, ret_addr);
    } else {
        std.heap.c_allocator.rawFree(bytes, alignment, ret_addr);
    }
}

const reclaiming_vtable: std.mem.Allocator.VTable = .{
    .alloc = reclaimAlloc,
    .resize = reclaimResize,
    .remap = reclaimRemap,
    .free = reclaimFree,
};

/// Process-wide allocator used by `burnish` and `burnish-http`: fast libc slabs for
/// `< 1 MiB` hot-path objects, direct OS `mmap`/`munmap` for `>= 1 MiB` slabs.
pub fn processAllocator() std.mem.Allocator {
    if (comptime !builtin.link_libc) return std.heap.smp_allocator;
    return .{
        .ptr = undefined,
        .vtable = &reclaiming_vtable,
    };
}

/// Configure process-wide glibc `ptmalloc2` thresholds once at startup.
/// Safe to call multiple times; no-op on non-glibc targets.
pub fn configureProcessAllocator() void {
    if (comptime !supported) return;
    _ = glibc.mallopt(M_MMAP_THRESHOLD, mmap_threshold_bytes);
    _ = glibc.mallopt(M_TRIM_THRESHOLD, trim_threshold_bytes);
}

/// Lock-free 1-second CAS rate-limiter shared by `trimProcessHeap` and unit tests.
pub fn shouldTriggerTrim(last_ns: *std.atomic.Value(i64), now_ns: i96) bool {
    const now_i64: i64 = @intCast(@min(@as(i96, std.math.maxInt(i64)), @max(@as(i96, 1), now_ns)));
    const prev = last_ns.load(.monotonic);
    if (prev != 0 and now_i64 -| prev < min_trim_interval_ns) return false;
    return last_ns.cmpxchgStrong(prev, now_i64, .acq_rel, .monotonic) == null;
}

/// Opportunistically return freed glibc small-arena pages to Linux, rate-limited so
/// concurrent shard flushes/checkpoints never serialize on glibc's global arena lock.
/// Returns `true` if `malloc_trim(0)` was actually invoked.
pub fn trimProcessHeap(now_ns: i96) bool {
    if (comptime !supported) return false;
    if (!shouldTriggerTrim(&last_trim_ns, now_ns)) return false;
    _ = glibc.malloc_trim(0);
    return true;
}

/// Unconditionally invoke `malloc_trim(0)` on Linux glibc (for explicit reclaim
/// checkpoints and verification tests). Returns whether memory was released.
pub fn trimProcessHeapNow() bool {
    if (comptime !supported) return false;
    return glibc.malloc_trim(0) != 0;
}

test "heap_tune processAllocator handles small, large, cross-threshold realloc, and aligned buffers" {
    const a = processAllocator();
    const small = try a.alloc(u8, 4096);
    @memset(small, 0x5a);
    const grown = try a.realloc(small, large_mmap_threshold + 4096);
    for (grown[0..4096]) |b| try std.testing.expectEqual(@as(u8, 0x5a), b);
    @memset(grown[4096..], 0xa5);
    const shrunk = try a.realloc(grown, 2048);
    for (shrunk) |b| try std.testing.expectEqual(@as(u8, 0x5a), b);
    a.free(shrunk);

    const aligned_large = try a.alignedAlloc(u8, .fromByteUnits(64), large_mmap_threshold * 2);
    defer a.free(aligned_large);
    try std.testing.expectEqual(@as(usize, 0), @intFromPtr(aligned_large.ptr) % 64);
    @memset(aligned_large, 0x33);
}
