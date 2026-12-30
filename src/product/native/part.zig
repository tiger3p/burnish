//! Immutable physical image of selected native layouts. RAM edits preserve the
//! base address space; adding a run does not rebuild every old value overlay.
const std = @import("std");
const builtin = @import("builtin");
const A = std.mem.Allocator;

fn adviseDontNeed(slice: []const u8) void {
    if (comptime builtin.os.tag != .macos and builtin.os.tag != .linux) return;
    if (slice.len == 0) return;
    const page = std.heap.pageSize();
    const start_addr = @intFromPtr(slice.ptr);
    const aligned_start = std.mem.alignForward(usize, start_addr, page);
    const end_addr = start_addr + slice.len;
    const aligned_end = std.mem.alignBackward(usize, end_addr, page);
    if (aligned_end <= aligned_start) return;
    const ptr: [*]align(std.heap.page_size_min) u8 = @ptrFromInt(aligned_start);
    const aligned = ptr[0 .. aligned_end - aligned_start];
    if (comptime builtin.os.tag == .macos) {
        // On macOS XNU, MADV_DONTNEED does not unmap clean file pages from
        // process pmap/ru_maxrss; msync(MS_INVALIDATE) evicts them cleanly.
        std.posix.msync(aligned, std.posix.MSF.INVALIDATE) catch {};
    } else {
        std.posix.madvise(aligned.ptr, aligned.len, std.posix.MADV.DONTNEED) catch {};
    }
}

fn adviseColdSegments(snapshot: *const Snapshot) void {
    // Only `binary_file` (the `_key` column) is scanned during `prepareNativeKeys`.
    // Leaving untouched segment files (`.store`, `.pos`, `.term`, `.idx`, ...) in
    // the OS write-back cache avoids massive NVMe page-in storms when `restart.save`
    // and `tier_compact` read them shortly afterward while never inflating pmap RSS.
    for (snapshot.reader().segments) |seg| {
        if (seg.binary_file) |r| {
            if (r.supportsPageAdvice()) if (r.slice()) |bytes| adviseDontNeed(bytes);
        }
    }
}
const envs = @import("../../runtime/environment.zig");
const Files = @import("files.zig").Files;
const native = @import("wimble_kernel").index.read.native_base;
const images = @import("wimble_kernel").values.image;
const Snapshot = @import("wimble_kernel").index.read.query_snapshot.Snapshot;
const keys = @import("key_order.zig");
const receipts = @import("../storage/component_receipt.zig");
/// Shared only by Parts with the exact same immutable base and file owner.
/// Each Part retains both pointers and releases this proof before those leases.
pub const Provenance = struct {
    environment: ?envs.Lease,
    references: std.atomic.Value(usize) = .init(1),
    base: *const native.NativeBase,
    files: *Files,
    registration: receipts.Slot = .{},
    fn create(environment: *envs.Environment, files: *Files, base: *const native.NativeBase) !*Provenance {
        var lease: ?envs.Lease = try environment.retain();
        errdefer envs.Lease.release(&lease);
        const self = try environment.allocator.create(Provenance);
        self.* = .{ .environment = lease, .base = base, .files = files };
        return self;
    }
    fn retain(self: *Provenance) !*Provenance {
        var n = self.references.load(.monotonic);
        while (true) {
            if (n == 0 or n == std.math.maxInt(usize)) return error.TooManyReaders;
            if (self.references.cmpxchgWeak(n, n + 1, .monotonic, .monotonic)) |actual| n = actual else return self;
        }
    }
    fn release(self: *Provenance) void {
        const n = self.references.fetchSub(1, .acq_rel);
        std.debug.assert(n != 0);
        if (n != 1) return;
        self.registration.deinit();
        var lease = self.environment;
        lease.?.allocator().destroy(self);
        envs.Lease.release(&lease);
    }
};
pub const Part = struct {
    pub fn freshOwnerHeapBytes() usize {
        return @sizeOf(Part) + @sizeOf(Provenance);
    }
    environment: ?envs.Lease,
    references: std.atomic.Value(usize) = .init(1),
    files: *Files,
    id: [32]u8,
    base: *native.NativeBase,
    values: *images.ValueImage,
    live: *images.LiveImage,
    snapshot: *Snapshot,
    key_field: u16,
    key_order: *keys.Order,
    provenance: *Provenance,
    /// The appended seal already owns exactly this cohort's immutable layouts.
    /// Retain that proof and backing without another subset composition.
    /// Include the seal's per-run layout identities so two independent lanes or
    /// rotated Writers with matching segment counts never collide in `Image.parts`.
    pub fn create(environment: *envs.Environment, files: *Files, base: *const native.NativeBase, binding: keys.Binding) !*Part {
        var h = std.crypto.hash.sha2.Sha256.init(.{});
        h.update("burnish-native-part-v1");
        h.update(&base.fingerprint());
        for (base.layouts()) |layout| h.update(&layout.id);
        return restore(environment, files, h.finalResult(), base, binding);
    }
    /// A verified restart descriptor binds the old logical part identity to
    /// newly opened files with exactly the same layout/address space.
    pub fn restore(environment: *envs.Environment, files: *Files, id: [32]u8, base: *const native.NativeBase, binding: keys.Binding) !*Part {
        const a = environment.allocator;
        const held = try base.retain();
        defer held.release();
        const values = try images.ValueImage.empty(a, held);
        defer values.release();
        const live = try images.LiveImage.baseLiveness(a, held);
        defer live.release();
        return adopt(environment, files, id, base, values, live, binding, null, a, null);
    }
    fn adopt(environment: *envs.Environment, files: *Files, id: [32]u8, base: *const native.NativeBase, values: *images.ValueImage, live: *images.LiveImage, binding: keys.Binding, previous: ?*const keys.Order, key_allocator: A, prior_provenance: ?*Provenance) !*Part {
        var lease: ?envs.Lease = try environment.retain();
        errdefer envs.Lease.release(&lease);
        const a = lease.?.allocator();
        const self = try a.create(Part);
        errdefer a.destroy(self);
        const f = try files.retain();
        errdefer f.release() catch |err| std.log.err("native part cleanup: {s}", .{@errorName(err)});
        const b = try base.retain();
        errdefer b.release();
        const v = try values.retain();
        errdefer v.release();
        const l = try live.retain();
        errdefer l.release();
        const snapshot = try Snapshot.derive(a, b, values, live);
        errdefer snapshot.release();
        const provenance = if (prior_provenance) |old| proof: {
            if (old.base != base or old.files != files) return error.UnrelatedNativeProvenance;
            break :proof try old.retain();
        } else try Provenance.create(environment, files, base);
        errdefer provenance.release();
        const order = if (previous) |old| try old.rebindNativeKeys(key_allocator, snapshot.reader()) else try keys.Order.prepareNativeKeys(key_allocator, snapshot.reader(), binding.field, binding.namespace);
        // Release freshly written/mapped cold Core segment pages (docstore,
        // postings, term dicts) from process resident tables; queries fault in
        // only the specific pages they read.
        if (previous == null) adviseColdSegments(snapshot);
        self.* = .{ .environment = lease, .files = f, .id = id, .base = b, .values = v, .live = l, .snapshot = snapshot, .key_field = binding.field, .key_order = order, .provenance = provenance };
        return self;
    }
    pub fn changed(self: *const Part, environment: *envs.Environment, rows: []const images.RowUpdate, liveness: []const images.LiveUpdate) !*Part {
        const a = environment.allocator;
        const values = try self.values.withRows(a, rows);
        defer values.release();
        const live = try self.live.withLiveness(a, liveness);
        defer live.release();
        return adopt(environment, self.files, self.id, self.base, values, live, .{ .field = self.key_field, .namespace = self.key_order.namespace() }, self.key_order, a, self.provenance);
    }
    pub fn liveDocuments(self: *const Part) u64 {
        return self.snapshot.reader().numDocs();
    }
    /// A value export preserves logical addresses while replacing their physical
    /// file binding. No input RAM row is retained by this completed base.
    pub fn exported(self: *const Part, environment: *envs.Environment, files: *Files, base: *const native.NativeBase, key_allocator: A) !*Part {
        if (!std.meta.eql(self.base.schemaBinding().fingerprint(), base.schemaBinding().fingerprint())) return error.CheckpointSchemaMismatch;
        const prior = self.base.layouts();
        if (prior.len != base.layouts().len) return error.CheckpointLayoutMismatch;
        for (prior, base.layouts()) |old, next| if (!std.meta.eql(old, next)) return error.CheckpointLayoutMismatch;
        return self.compacted(environment, files, base, key_allocator);
    }
    /// Core owns renumbering; the product keeps its stable part identity. The
    /// checkpoint owner must replace the corresponding key/address map too.
    pub fn compacted(self: *const Part, environment: *envs.Environment, files: *Files, base: *const native.NativeBase, key_allocator: A) !*Part {
        if (!std.meta.eql(self.base.schemaBinding().fingerprint(), base.schemaBinding().fingerprint())) return error.CheckpointSchemaMismatch;
        const a = environment.allocator;
        const held = try base.retain();
        defer held.release();
        const values = try images.ValueImage.empty(a, held);
        defer values.release();
        const live = try images.LiveImage.baseLiveness(a, held);
        defer live.release();
        return adopt(environment, files, self.id, base, values, live, .{ .field = self.key_field, .namespace = self.key_order.namespace() }, null, key_allocator, null);
    }
    /// CPU worker. C and current share the original base; output contains C in
    /// files. Reapply only differing immutable row handles and liveness bits.
    pub fn rebased(self: *const Part, captured: *const Part, output: *const Part, relocation: ?@import("relocation.zig").Relocation) !*Part {
        if (self.base != captured.base or !std.mem.eql(u8, &self.id, &captured.id)) return error.UnrelatedNativeCheckpoint;
        if (relocation) |receipt| {
            if (!std.mem.eql(u8, &receipt.part, &self.id) or !std.mem.eql(u8, &receipt.target_part, &output.id)) return error.UnrelatedNativeCheckpoint;
        } else if (!std.mem.eql(u8, &self.id, &output.id)) return error.UnrelatedNativeCheckpoint;
        const a = output.environment.?.allocator();
        var rows: std.ArrayList(images.RowUpdate) = .empty;
        defer rows.deinit(a);
        var deleted: std.ArrayList(images.LiveUpdate) = .empty;
        defer deleted.deinit(a);
        if (!std.mem.eql(u8, &self.values.fingerprint(), &captured.values.fingerprint())) {
            for (self.base.layouts(), 0..) |_, ordinal| {
                const segment: u32 = @intCast(ordinal);
                for (0..self.base.schemaBinding().borrow().numFields()) |field_index| {
                    const field: u16 = @intCast(field_index);
                    var cursor = self.values.fieldIterator(segment, field);
                    while (cursor.next()) |entry| {
                        const location = images.Address{ .segment = segment, .doc = entry.doc };
                        if (captured.values.get(location, field) != entry.row) {
                            const target = if (relocation) |r| try r.address(self.base, location) orelse {
                                if (!self.live.isDeleted(location)) return error.CheckpointResurrection;
                                continue;
                            } else location;
                            try rows.append(a, .{ .address = target, .field = field, .row = entry.row });
                        }
                    }
                }
            }
        }
        if (!std.mem.eql(u8, &self.live.fingerprint(), &captured.live.fingerprint())) {
            for (self.base.layouts(), 0..) |layout, ordinal| {
                const segment: u32 = @intCast(ordinal);
                const words = std.math.divCeil(u64, layout.docs, 64) catch unreachable;
                for (0..@intCast(words)) |word_index| {
                    const index: u32 = @intCast(word_index);
                    const current = self.live.word(segment, index);
                    var differences = current ^ captured.live.word(segment, index);
                    while (differences != 0) {
                        const bit: u6 = @intCast(@ctz(differences));
                        const location = images.Address{ .segment = segment, .doc = @intCast(word_index * 64 + bit) };
                        const live = current & (@as(u64, 1) << bit) == 0;
                        // A file deletion is irreversible at this address. A
                        // recreated entity has a new address, never resurrection.
                        const target = if (relocation) |r| try r.address(self.base, location) orelse {
                            if (live) return error.CheckpointResurrection;
                            differences &= differences - 1;
                            continue;
                        } else location;
                        if (live and output.live.isDeleted(target)) return error.CheckpointResurrection;
                        try deleted.append(a, .{ .address = target, .live = live });
                        differences &= differences - 1;
                    }
                }
            }
        }
        // Sort relocated updates into strict `ValueImage` `(segment, field, doc)` and
        // `LiveImage` `(segment, doc)` order so compaction rebase never hits `error.UnsortedUpdates` (`ZS-366`).
        if (rows.items.len > 1) {
            std.mem.sort(images.RowUpdate, rows.items, {}, struct {
                fn lessThan(_: void, lhs: images.RowUpdate, rhs: images.RowUpdate) bool {
                    if (lhs.address.segment != rhs.address.segment) return lhs.address.segment < rhs.address.segment;
                    if (lhs.field != rhs.field) return lhs.field < rhs.field;
                    return lhs.address.doc < rhs.address.doc;
                }
            }.lessThan);
        }
        if (deleted.items.len > 1) {
            std.mem.sort(images.LiveUpdate, deleted.items, {}, struct {
                fn lessThan(_: void, lhs: images.LiveUpdate, rhs: images.LiveUpdate) bool {
                    if (lhs.address.segment != rhs.address.segment) return lhs.address.segment < rhs.address.segment;
                    return lhs.address.doc < rhs.address.doc;
                }
            }.lessThan);
        }
        return output.changed(output.environment.?.environment, rows.items, deleted.items);
    }

    /// Rebase helper when a captured source part was concurrently pruned completely dead
    /// (`error.UnknownNativePart`) between compaction capture and rebase: marks every
    /// relocated live document from `captured` as deleted in `output` (`ZS-447`).
    pub fn rebaseAllDeleted(captured: *const Part, output: *const Part, relocation: @import("relocation.zig").Relocation) !*Part {
        if (!std.mem.eql(u8, &relocation.part, &captured.id) or !std.mem.eql(u8, &relocation.target_part, &output.id)) {
            return error.UnrelatedNativeCheckpoint;
        }
        const a = output.environment.?.allocator();
        var deleted: std.ArrayList(images.LiveUpdate) = .empty;
        defer deleted.deinit(a);
        for (captured.base.layouts(), 0..) |layout, ordinal| {
            const segment: u32 = @intCast(ordinal);
            var doc: u32 = 0;
            while (doc < layout.docs) : (doc += 1) {
                const location = images.Address{ .segment = segment, .doc = doc };
                if (captured.live.isDeleted(location)) continue;
                const target = (try relocation.address(captured.base, location)) orelse continue;
                if (!output.live.isDeleted(target)) {
                    try deleted.append(a, .{ .address = target, .live = false });
                }
            }
        }
        if (deleted.items.len > 1) {
            std.mem.sort(images.LiveUpdate, deleted.items, {}, struct {
                fn lessThan(_: void, lhs: images.LiveUpdate, rhs: images.LiveUpdate) bool {
                    if (lhs.address.segment != rhs.address.segment) return lhs.address.segment < rhs.address.segment;
                    return lhs.address.doc < rhs.address.doc;
                }
            }.lessThan);
        }
        return output.changed(output.environment.?.environment, &.{}, deleted.items);
    }
    pub fn address(self: *const Part, layout: native.LayoutId, doc: u32) !images.Address {
        for (self.base.layouts(), 0..) |l, i| if (std.mem.eql(u8, &l.id, &layout)) {
            if (doc >= l.docs) return error.InvalidDocument;
            return .{ .segment = @intCast(i), .doc = doc };
        };
        return error.UnknownNativeLayout;
    }
    pub fn retain(self: *Part) !*Part {
        var old = self.references.load(.monotonic);
        while (true) {
            if (old == std.math.maxInt(usize)) return error.TooManyReaders;
            if (self.references.cmpxchgWeak(old, old + 1, .monotonic, .monotonic)) |actual| old = actual else return self;
        }
    }
    /// IO/reclaim, after worker snapshots have returned.
    pub fn release(self: *Part) void {
        const old = self.references.fetchSub(1, .acq_rel);
        std.debug.assert(old != 0);
        if (old != 1) return;
        const a = self.environment.?.allocator();
        self.key_order.release();
        self.snapshot.release();
        self.live.release();
        self.values.release();
        self.provenance.release();
        self.base.release();
        self.files.release() catch |err| std.log.err("native part cleanup: {s}", .{@errorName(err)});
        var lease = self.environment;
        a.destroy(self);
        envs.Lease.release(&lease);
    }
};
