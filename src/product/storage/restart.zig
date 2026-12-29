//! Persistent search generations: immutable component files and a small manifest.
//! Checkpoint IO installs names once; normal startup only opens existing files.
const std = @import("std");
const envs = @import("../../runtime/environment.zig");
const artifacts = @import("artifacts.zig");
const search = @import("search.zig");
const search_input = @import("search_input.zig");
const encrypted_io = @import("encrypted_io.zig");
const maps = @import("map.zig");
const Runs = @import("map_runs.zig").Runs;
const RunMap = @import("../read/run_map.zig").RunMap;
const TermTable = @import("../read/term_stats.zig").TermTable;
const gen = @import("../read/generation.zig");
const Schema = @import("../source/schema.zig").Schema;
const account = @import("../native/account.zig");
const Files = @import("../native/files.zig").Files;
const Part = @import("../native/part.zig").Part;
const core = @import("wimble_kernel").index.checkpoint.@"export";
const Directory = @import("wimble_kernel").index.catalog.directory.Directory;
const SegmentResolver = @import("wimble_kernel").index.catalog.directory.SegmentResolver;
const barrier = @import("../journal/durability.zig");
const Hash = @import("../../protocol/sha256.zig").Sha256;
const codec = @import("../codec.zig");
const NativeLayout = @import("wimble_kernel").index.read.native_base.DocumentLayout;
const A = std.mem.Allocator;
const roles = std.enums.values(maps.Role);
const header_bytes = 60;
const image_magic = "BRIMAGE7";
const receipts = @import("component_receipt.zig");
const component_bundle = @import("image_bundle.zig");
const DenseReverse = @import("../read/relations_csr.zig").DenseReverse;
pub const Context = struct { store: *artifacts.Store, scope: u64, identity: [32]u8, body_refs_digest: u64 = 0 };
const StoredMap = struct { descriptor: maps.Descriptor, file: [32]u8, checksums: []const u32 };
const StoredCsr = struct { file: [32]u8, bytes: u64, reverse_digest: [32]u8, sources_digest: [32]u8, entities_digest: [32]u8 };
const Native = struct { id: [32]u8, descriptor: core.Descriptor, files: []const [32]u8 };
const Metadata = struct {
    identity: [32]u8,
    binding: gen.Binding,
    covered: u64,
    source_first: ?u64,
    canonical_index: u64,
    body_refs_digest: u64 = 0,
    min_expires_at_ms: u64 = std.math.maxInt(u64),
    documents: u64,
    statistics_version: u64,
    relations_next_epoch: u64 = 1,
    relations_has_retired_sources: bool = true,
    relations_has_edge_deletes: bool = true,
    maps: [roles.len][]StoredMap,
    native: []const Native,
    csr: ?StoredCsr = null,
};
const ParsedMetadata = struct {
    arena: std.heap.ArenaAllocator,
    value: Metadata,
    fn deinit(self: ParsedMetadata) void {
        var arena = self.arena;
        arena.deinit();
    }
};
fn encodeBinding(w: *codec.Writer, b: gen.Binding) !void {
    try w.bytes.appendSlice(w.allocator, &b.schema);
    try w.int(u64, b.scope);
    try w.int(u64, b.cut);
    try w.bytes.appendSlice(w.allocator, &b.content);
    try w.bytes.appendSlice(w.allocator, &b.stats);
}
fn decodeBinding(r: *codec.Reader) !gen.Binding {
    return .{
        .schema = (try r.take(32))[0..32].*,
        .scope = try r.int(u64),
        .cut = try r.int(u64),
        .content = (try r.take(32))[0..32].*,
        .stats = (try r.take(32))[0..32].*,
    };
}
fn encodeMetadata(a: A, meta: Metadata) ![]u8 {
    var w = codec.Writer{ .allocator = a };
    errdefer w.deinit();
    try w.bytes.appendSlice(a, &meta.identity);
    try encodeBinding(&w, meta.binding);
    try w.int(u64, meta.covered);
    try w.int(u8, @intFromBool(meta.source_first != null));
    if (meta.source_first) |first| try w.int(u64, first);
    try w.int(u64, meta.canonical_index);
    try w.int(u64, meta.body_refs_digest);
    try w.int(u64, meta.min_expires_at_ms);
    try w.int(u64, meta.documents);
    try w.int(u64, meta.statistics_version);
    try w.int(u64, meta.relations_next_epoch);
    const rel_flags: u8 = (@as(u8, @intFromBool(meta.relations_has_retired_sources))) | (@as(u8, @intFromBool(meta.relations_has_edge_deletes)) << 1);
    try w.int(u8, rel_flags);
    for (meta.maps) |runs| {
        try w.int(u32, std.math.cast(u32, runs.len) orelse return error.InvalidImage);
        for (runs) |item| {
            try w.int(u16, @intFromEnum(item.descriptor.role));
            try encodeBinding(&w, .{
                .schema = item.descriptor.binding.schema,
                .scope = item.descriptor.binding.scope,
                .cut = item.descriptor.binding.cut,
                .content = item.descriptor.binding.content,
                .stats = item.descriptor.binding.stats,
            });
            try w.int(u64, item.descriptor.plan.records);
            try w.int(u64, item.descriptor.plan.index_offset);
            try w.int(u64, item.descriptor.plan.bytes);
            try w.bytes.appendSlice(a, &item.descriptor.digest);
            try w.bytes.appendSlice(a, &item.file);
            try w.int(u32, std.math.cast(u32, item.checksums.len) orelse return error.InvalidImage);
            for (item.checksums) |crc| try w.int(u32, crc);
        }
    }
    try w.int(u32, std.math.cast(u32, meta.native.len) orelse return error.InvalidImage);
    for (meta.native) |part| {
        try w.bytes.appendSlice(a, &part.id);
        try w.int(u16, part.descriptor.format_version);
        try w.blob(part.descriptor.metadata);
        try w.bytes.appendSlice(a, &part.descriptor.input_fingerprint);
        try w.bytes.appendSlice(a, &part.descriptor.digest);
        try w.int(u32, std.math.cast(u32, part.descriptor.layouts.len) orelse return error.InvalidImage);
        for (part.descriptor.layouts) |layout| {
            try w.bytes.appendSlice(a, &layout.id);
            try w.int(u32, layout.docs);
        }
        try w.int(u32, std.math.cast(u32, part.descriptor.files.len) orelse return error.InvalidImage);
        for (part.descriptor.files) |file| {
            try w.bytes.appendSlice(a, &file.segment);
            try w.blob(file.ext);
            try w.int(u64, file.bytes);
            try w.int(u32, file.crc32);
        }
        try w.int(u32, std.math.cast(u32, part.files.len) orelse return error.InvalidImage);
        for (part.files) |fid| try w.bytes.appendSlice(a, &fid);
    }
    try w.int(u8, @intFromBool(meta.csr != null));
    if (meta.csr) |csr| {
        try w.bytes.appendSlice(a, &csr.file);
        try w.int(u64, csr.bytes);
        try w.bytes.appendSlice(a, &csr.reverse_digest);
        try w.bytes.appendSlice(a, &csr.sources_digest);
        try w.bytes.appendSlice(a, &csr.entities_digest);
    }
    return w.bytes.toOwnedSlice(a);
}
fn decodeMetadata(a: A, bytes: []const u8) !ParsedMetadata {
    var arena = std.heap.ArenaAllocator.init(a);
    errdefer arena.deinit();
    const aa = arena.allocator();
    var r = codec.Reader{ .bytes = bytes };
    const id_bytes = (try r.take(32))[0..32].*;
    const binding = try decodeBinding(&r);
    const covered = try r.int(u64);
    const has_sf = try r.int(u8);
    if (has_sf > 1) return error.InvalidImage;
    const source_first: ?u64 = if (has_sf == 1) try r.int(u64) else null;
    const canonical_index = try r.int(u64);
    const body_refs_digest = try r.int(u64);
    const min_expires_at_ms = try r.int(u64);
    const documents = try r.int(u64);
    const statistics_version = try r.int(u64);
    const relations_next_epoch = try r.int(u64);
    const rel_flags = try r.int(u8);
    if (rel_flags > 3) return error.InvalidImage;
    var stored_maps: [roles.len][]StoredMap = undefined;
    for (&stored_maps) |*slot| {
        const run_count = try r.count(1);
        if (run_count > Runs.capacity) return error.InvalidImage;
        const runs = try aa.alloc(StoredMap, run_count);
        for (runs) |*item| {
            const raw_role = try r.int(u16);
            const role = std.enums.fromInt(maps.Role, raw_role) orelse return error.InvalidImage;
            const mb = try decodeBinding(&r);
            const plan = maps.Plan{
                .records = try r.int(u64),
                .index_offset = try r.int(u64),
                .bytes = try r.int(u64),
            };
            const digest = (try r.take(32))[0..32].*;
            const file_id = (try r.take(32))[0..32].*;
            const crc_count = try r.count(4);
            const checksums = try aa.alloc(u32, crc_count);
            for (checksums) |*crc| crc.* = try r.int(u32);
            item.* = .{
                .descriptor = .{
                    .role = role,
                    .binding = .{ .schema = mb.schema, .scope = mb.scope, .cut = mb.cut, .content = mb.content, .stats = mb.stats },
                    .plan = plan,
                    .digest = digest,
                },
                .file = file_id,
                .checksums = checksums,
            };
        }
        slot.* = runs;
    }
    const native_count = try r.count(32);
    const native_parts = try aa.alloc(Native, native_count);
    for (native_parts) |*part| {
        const pid = (try r.take(32))[0..32].*;
        const fmt_ver = try r.int(u16);
        const meta_blob = try aa.dupe(u8, try r.blob());
        const input_fp = (try r.take(32))[0..32].*;
        const desc_digest = (try r.take(32))[0..32].*;
        const layout_count = try r.count(36);
        const layouts = try aa.alloc(NativeLayout, layout_count);
        for (layouts) |*l| {
            l.* = .{ .id = (try r.take(32))[0..32].*, .docs = try r.int(u32) };
        }
        const file_count = try r.count(16);
        const files = try aa.alloc(core.File, file_count);
        for (files) |*f| {
            const seg = (try r.take(@sizeOf(@FieldType(core.File, "segment"))))[0..@sizeOf(@FieldType(core.File, "segment"))].*;
            const ext = try aa.dupe(u8, try r.blob());
            f.* = .{ .segment = seg, .ext = ext, .bytes = try r.int(u64), .crc32 = try r.int(u32) };
        }
        const fid_count = try r.count(32);
        const fids = try aa.alloc([32]u8, fid_count);
        for (fids) |*fid| fid.* = (try r.take(32))[0..32].*;
        part.* = .{
            .id = pid,
            .descriptor = .{
                .format_version = fmt_ver,
                .metadata = meta_blob,
                .layouts = layouts,
                .input_fingerprint = input_fp,
                .files = files,
                .digest = desc_digest,
            },
            .files = fids,
        };
    }
    const has_csr = try r.int(u8);
    if (has_csr > 1) return error.InvalidImage;
    const stored_csr: ?StoredCsr = if (has_csr == 1) .{
        .file = (try r.take(32))[0..32].*,
        .bytes = try r.int(u64),
        .reverse_digest = (try r.take(32))[0..32].*,
        .sources_digest = (try r.take(32))[0..32].*,
        .entities_digest = (try r.take(32))[0..32].*,
    } else null;
    try r.end();
    return .{
        .arena = arena,
        .value = .{
            .identity = id_bytes,
            .binding = binding,
            .covered = covered,
            .source_first = source_first,
            .canonical_index = canonical_index,
            .body_refs_digest = body_refs_digest,
            .min_expires_at_ms = min_expires_at_ms,
            .documents = documents,
            .statistics_version = statistics_version,
            .relations_next_epoch = relations_next_epoch,
            .relations_has_retired_sources = (rel_flags & 1) != 0,
            .relations_has_edge_deletes = (rel_flags & 2) != 0,
            .maps = stored_maps,
            .native = native_parts,
            .csr = stored_csr,
        },
    };
}
/// One authenticated prior head, protected before component acquisition. This
/// bounds lookup metadata to one image and never touches component bodies.
const ReuseSet = struct {
    allocator: A,
    lease: artifacts.Lease,
    root: artifacts.Guard,
    metadata: ParsedMetadata,
    native: std.AutoHashMapUnmanaged([32]u8, usize) = .empty,
    fn open(a: A, context: Context, directory: std.Io.Dir, binding: gen.Binding) !?ReuseSet {
        return openChecked(a, context, directory, binding) catch |err| {
            if (reconstructible(err)) return null;
            return err;
        };
    }
    fn openChecked(a: A, context: Context, directory: std.Io.Dir, binding: gen.Binding) !?ReuseSet {
        const id = try head(directory, context.store.io, context.scope) orelse return null;
        var lease = context.store.acquire(id) catch |err| switch (err) {
            error.ArtifactMissing, error.ArtifactUnavailable => return null,
            else => return err,
        };
        errdefer lease.deinit() catch |err| std.log.err("reuse manifest close: {s}", .{@errorName(err)});
        var root = try context.store.protect(id);
        errdefer root.deinit();
        const parsed = try readMetadata(a, context.store, lease.file, id);
        errdefer parsed.deinit();
        const meta = parsed.value;
        if (!std.mem.eql(u8, &meta.identity, &context.identity) or meta.binding.scope != binding.scope or !std.mem.eql(u8, &meta.binding.schema, &binding.schema)) return error.StaleRestart;
        const ids = try dependencies(a, meta);
        defer a.free(ids);
        try context.store.bindFiles(id, ids);
        var result = ReuseSet{ .allocator = a, .lease = lease, .root = root, .metadata = parsed };
        errdefer result.native.deinit(a);
        try result.native.ensureTotalCapacity(a, @intCast(meta.native.len));
        for (meta.native, 0..) |part, i| {
            const entry = result.native.getOrPutAssumeCapacity(part.id);
            if (entry.found_existing) return error.DuplicateRestartPart;
            entry.value_ptr.* = i;
        }
        return result;
    }
    fn nativeMatch(self: *const ReuseSet, receipt: *const receipts.Receipt, id: [32]u8, descriptor: core.Descriptor) ?Native {
        const previous = self.metadata.value.native[self.native.get(id) orelse return null];
        if (!sameNative(previous.descriptor, descriptor) or !receipt.matches(self.lease.store, descriptor.digest, previous.files)) return null;
        return previous;
    }
    fn mapMatch(self: *const ReuseSet, receipt: *const receipts.Receipt, role: maps.Role, descriptor: maps.Descriptor) ?StoredMap {
        for (self.metadata.value.maps[@backingInt(role) - 1]) |previous| {
            if (std.meta.eql(previous.descriptor, descriptor) and receipt.matches(self.lease.store, descriptor.digest, &.{previous.file})) return previous;
        }
        return null;
    }
    fn csrMatch(self: *const ReuseSet, rev_dig: [32]u8, src_dig: [32]u8, ent_dig: [32]u8) ?StoredCsr {
        const previous = self.metadata.value.csr orelse return null;
        if (std.mem.eql(u8, &previous.reverse_digest, &rev_dig) and std.mem.eql(u8, &previous.sources_digest, &src_dig) and std.mem.eql(u8, &previous.entities_digest, &ent_dig)) return previous;
        return null;
    }
    fn deinit(self: *ReuseSet) void {
        self.native.deinit(self.allocator);
        self.metadata.deinit();
        self.root.deinit();
        self.lease.deinit() catch |err| std.log.err("reuse manifest close: {s}", .{@errorName(err)});
        self.* = undefined;
    }
};
fn sameNative(a: core.Descriptor, b: core.Descriptor) bool {
    if (a.format_version != b.format_version or !std.mem.eql(u8, &a.digest, &b.digest) or !std.mem.eql(u8, &a.input_fingerprint, &b.input_fingerprint) or !std.mem.eql(u8, a.metadata, b.metadata) or a.layouts.len != b.layouts.len or a.files.len != b.files.len) return false;
    for (a.layouts, b.layouts) |left, right| if (!std.meta.eql(left, right)) return false;
    for (a.files, b.files) |left, right| if (!std.mem.eql(u8, &left.segment, &right.segment) or !std.mem.eql(u8, left.ext, right.ext) or left.bytes != right.bytes or left.crc32 != right.crc32) return false;
    return true;
}
const Registration = struct { slot: *receipts.Slot, receipt: ?*receipts.Receipt };
fn publishRegistrations(list: []Registration, io: std.Io) void {
    for (list) |*item| {
        item.slot.install(io, item.receipt.?);
        item.receipt = null;
    }
}
pub const Restored = struct { image: *gen.Generation, covered: u64, canonical_index: u64, body_refs_digest: u64 };
/// Only an unusable derived image permits reconstruction from canonical source.
/// Resource, cancellation, provider and operational IO failures retain their
/// cause; rebuilding would repeat or amplify the same failure.
pub fn reconstructible(err: anyerror) bool {
    return switch (err) {
        error.CorruptRestartHead,
        error.CorruptRestartPath,
        error.CorruptImage,
        error.InvalidImage,
        error.TruncatedImage,
        error.CorruptImageFile,
        error.CorruptMap,
        error.CorruptVerifiedFile,
        error.CorruptVerifiedBlock,
        error.WrongMapBinding,
        error.CorruptFile,
        error.StaleRestart,
        error.InvalidRestartSchema,
        error.DuplicateRestartPart,
        error.InvalidLayout,
        error.FileNotFound,
        error.ArtifactMissing,
        error.ArtifactUnavailable,
        error.InvalidArtifactDependency,
        => true,
        else => false,
    };
}
pub fn identity(domain: [16]u8, scope: u64, first: u64, last: u64) [32]u8 {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update("burnish-local-restart");
    h.update(&domain);
    for ([_]u64{ scope, first, last }) |n| {
        var bytes: [8]u8 = undefined;
        std.mem.writeInt(u64, &bytes, n, .little);
        h.update(&bytes);
    }
    return h.finalResult();
}
fn name(scope: u64, buffer: []u8) ![]const u8 {
    return std.fmt.bufPrint(buffer, "restart-{d}", .{scope});
}
fn head(directory: std.Io.Dir, io: std.Io, scope: u64) !?[32]u8 {
    var buffer: [96]u8 = undefined;
    const file = directory.openFile(io, try name(scope, &buffer), .{}) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return err,
    };
    defer file.close(io);
    var result: [32]u8 = undefined;
    if (try file.length(io) != result.len or try file.readPositionalAll(io, &result, 0) != result.len) return error.CorruptRestartHead;
    return result;
}
fn validateFile(file: core.File) !void {
    if (file.ext.len == 0 or std.mem.indexOfAny(u8, file.ext, "/\\\x00") != null or std.mem.indexOf(u8, file.ext, "..") != null) return error.CorruptRestartPath;
    for (file.segment) |c| if (!std.ascii.isAlphanumeric(c) and c != '-' and c != '_') return error.CorruptRestartPath;
}

const MapOwner = struct {
    environment: ?envs.Lease,
    body: artifacts.Lease,
    reference: artifacts.Store.Reference,
    charge: ?account.Reservation,
    fn release(pointer: *anyopaque) void {
        const self: *MapOwner = @ptrCast(@alignCast(pointer));
        const store = self.body.store;
        // Retain Store identity across the last body close and collection.
        var reference = self.reference;
        defer reference.deinit();
        const id = self.body.entry.digest;
        self.body.deinit() catch |err| std.log.err("restored map close: {s}", .{@errorName(err)});
        store.discardUnused(id) catch |err| std.log.err("restored map collection: {s}", .{@errorName(err)});
        account.Reservation.release(&self.charge);
        var held = self.environment;
        held.?.allocator().destroy(self);
        envs.Lease.release(&held);
    }
};

/// On success, the map owns both its body FD and mapping reservation. Raw-open
/// failure leaves the reservation intact; later failure releases it with Map.
fn openMap(environment: *envs.Environment, store: *artifacts.Store, id: [32]u8, descriptor: maps.Descriptor, checksums: []const u32, reservation: *?account.Reservation) !*maps.Map {
    var held: ?envs.Lease = try environment.retain();
    errdefer if (held != null) envs.Lease.release(&held);
    var constructing = true;
    const owner = try environment.allocator.create(MapOwner);
    errdefer if (constructing) environment.allocator.destroy(owner);
    var reference = try store.reference();
    errdefer if (constructing) reference.deinit();
    var body = try store.acquire(id);
    errdefer if (constructing) body.deinit() catch |err| std.log.err("restored map open rollback: {s}", .{@errorName(err)});
    owner.* = .{ .environment = held, .body = body, .reference = reference, .charge = null };
    var cleanup: ?maps.Cleanup = .{ .context = owner, .run = MapOwner.release };
    const mapped = try maps.Map.openIndexed(environment.allocator, store.io, body.file, descriptor, checksums, &cleanup);
    constructing = false;
    held = null;
    owner.charge = reservation.*;
    reservation.* = null;
    errdefer mapped.release();
    mapped.store_backed = true;
    mapped.registration.install(store.io, try receipts.Receipt.create(mapped.allocator, store, descriptor.digest, &.{id}));
    return mapped;
}

const StoreNativeEntry = struct {
    segment: @FieldType(core.File, "segment"),
    ext: []u8 = "",
    bytes: u64 = 0,
    guard: artifacts.Guard,
};

/// Direct content-addressed Core `Directory.SegmentResolver` backed by `Store`
/// body guards. Eliminates per-image `files-<id>` and `read-native-<nonce>`
/// hardlink directories completely.
const StoreNativeResolver = struct {
    environment: ?envs.Lease,
    reference: artifacts.Store.Reference,
    references: std.atomic.Value(usize) = .init(1),
    entries: []StoreNativeEntry,
    protected: usize = 0,

    fn initEmpty(environment: *envs.Environment, store: *artifacts.Store, count: usize) !*StoreNativeResolver {
        var held: ?envs.Lease = try environment.retain();
        errdefer envs.Lease.release(&held);
        var reference = try store.reference();
        errdefer reference.deinit();
        const a = environment.allocator;
        const self = try a.create(StoreNativeResolver);
        errdefer a.destroy(self);
        const entries = try a.alloc(StoreNativeEntry, count);
        self.* = .{ .environment = held, .reference = reference, .entries = entries };
        return self;
    }

    fn openNative(environment: *envs.Environment, store: *artifacts.Store, descriptor: core.Descriptor, ids: []const [32]u8) !struct { files: *Files, resolver: *StoreNativeResolver } {
        if (ids.len != descriptor.files.len) return error.InvalidImage;
        const self = try initEmpty(environment, store, ids.len);
        var owner: ?*StoreNativeResolver = self;
        defer if (owner) |value| value.release();
        const a = environment.allocator;
        for (ids, descriptor.files) |id, file| {
            self.entries[self.protected] = .{
                .segment = file.segment,
                .ext = "",
                .bytes = file.bytes,
                .guard = try store.protect(id),
            };
            self.protected += 1;
        }
        for (descriptor.files, self.entries) |file, *entry| {
            try validateFile(file);
            entry.ext = try a.dupe(u8, file.ext);
        }
        const files = try Files.borrow(environment, store.directory, "", .{ .context = self, .run = releaseErased });
        owner = null;
        return .{ .files = files, .resolver = self };
    }

    fn find(self: *const StoreNativeResolver, segid: []const u8, ext: []const u8) ?*const StoreNativeEntry {
        for (self.entries[0..self.protected]) |*entry| {
            if (std.mem.eql(u8, &entry.segment, segid) and std.mem.eql(u8, entry.ext, ext)) return entry;
        }
        return null;
    }

    fn retain(self: *StoreNativeResolver) error{TooManyReaders}!void {
        var old = self.references.load(.monotonic);
        while (true) {
            if (old == 0 or old == std.math.maxInt(usize)) return error.TooManyReaders;
            if (self.references.cmpxchgWeak(old, old + 1, .monotonic, .monotonic)) |actual| old = actual else return;
        }
    }

    fn release(self: *StoreNativeResolver) void {
        const old = self.references.fetchSub(1, .acq_rel);
        std.debug.assert(old != 0);
        if (old != 1) return;
        const store = self.reference.store;
        const a = self.environment.?.allocator();
        for (self.entries[0..self.protected]) |*entry| {
            const id = entry.guard.digest();
            entry.guard.deinit();
            store.discardUnused(id) catch |err| std.log.err("restored native collection: {s}", .{@errorName(err)});
            if (entry.ext.len != 0) a.free(entry.ext);
        }
        a.free(self.entries);
        self.reference.deinit();
        var held = self.environment;
        a.destroy(self);
        envs.Lease.release(&held);
    }

    fn retainErased(ptr: *anyopaque) error{TooManyReaders}!void {
        const self: *StoreNativeResolver = @ptrCast(@alignCast(ptr));
        return self.retain();
    }

    fn releaseErased(ptr: *anyopaque) void {
        const self: *StoreNativeResolver = @ptrCast(@alignCast(ptr));
        self.release();
    }

    fn openFileErased(ptr: *anyopaque, segid: []const u8, ext: []const u8) anyerror!std.Io.File {
        const self: *StoreNativeResolver = @ptrCast(@alignCast(ptr));
        const entry = self.find(segid, ext) orelse return error.FileNotFound;
        return entry.guard.openRead();
    }

    fn fileSizeErased(ptr: *anyopaque, segid: []const u8, ext: []const u8) anyerror!u64 {
        const self: *StoreNativeResolver = @ptrCast(@alignCast(ptr));
        const entry = self.find(segid, ext) orelse return error.FileNotFound;
        return entry.bytes;
    }

    fn linkSourceErased(ptr: *anyopaque, segid: []const u8, ext: []const u8, path_buf: []u8) ?SegmentResolver.LinkSource {
        const self: *StoreNativeResolver = @ptrCast(@alignCast(ptr));
        const entry = self.find(segid, ext) orelse return null;
        const sub_path = entry.guard.filePath(path_buf) catch return null;
        return .{ .dir = self.reference.store.directory, .sub_path = sub_path };
    }

    fn segmentResolver(self: *StoreNativeResolver) SegmentResolver {
        return .{
            .context = self,
            .retain = retainErased,
            .release = releaseErased,
            .open_file = openFileErased,
            .file_size = fileSizeErased,
            .link_source = linkSourceErased,
        };
    }
};

const legacy_alias_prefix = "read-native-";
const legacy_alias_nonce_bytes = 16;
const legacy_alias_length = legacy_alias_prefix.len + legacy_alias_nonce_bytes * 2;

/// Exclusive startup cleanup for legacy `read-native-<nonce>` alias trees
/// created by older versions before direct `StoreNativeResolver` adoption.
fn cleanLegacyAliases(store: *artifacts.Store) !void {
    var directory = try store.directory.openDir(store.io, ".", .{ .iterate = true });
    defer directory.close(store.io);
    var cursor = directory.iterate();
    while (try cursor.next(store.io)) |entry| {
        if (entry.kind != .directory or entry.name.len != legacy_alias_length or !std.mem.startsWith(u8, entry.name, legacy_alias_prefix)) continue;
        var nonce: [legacy_alias_nonce_bytes]u8 = undefined;
        _ = std.fmt.hexToBytes(&nonce, entry.name[legacy_alias_prefix.len..]) catch continue;
        try directory.deleteTree(store.io, entry.name);
    }
}

fn isCleanPart(part: *const Part) bool {
    const num_fields = part.base.schemaBinding().borrow().numFields();
    for (part.base.layouts(), 0..) |_, ordinal| {
        const seg: u32 = @intCast(ordinal);
        if (part.live.extraDeletedCount(seg) != 0) return false;
        for (0..num_fields) |fid| {
            if (part.values.hasField(seg, @intCast(fid))) return false;
        }
    }
    return true;
}

/// Pinned immutable `Store`-backed handles captured from an active `Generation`
/// so `openHlcWithReuse` can retain unchanged maps and native parts in O(1)
/// without re-opening, re-verifying, or re-decrypting them after checkpoint save.
pub const ReuseHandles = struct {
    const MapItem = struct {
        file: [32]u8,
        descriptor: maps.Descriptor,
        map: *maps.Map,
    };
    const PartItem = struct {
        id: [32]u8,
        descriptor_digest: [32]u8,
        files: [][32]u8,
        part: *Part,
    };

    allocator: A,
    maps: std.ArrayList(MapItem) = .empty,
    parts: std.ArrayList(PartItem) = .empty,

    pub fn capture(a: A, io: std.Io, store: *artifacts.Store, source: *const gen.Generation) !ReuseHandles {
        var self = ReuseHandles{ .allocator = a };
        errdefer self.deinit();
        for (roles) |role| {
            const runs = search_input.mapOf(source, role).backing() orelse continue;
            for (runs.maps) |m| {
                if (!m.store_backed) continue;
                const receipt = (try m.registration.acquire(io)) orelse continue;
                defer receipt.release();
                if (receipt.store != store or receipt.files.len != 1) continue;
                if (!std.mem.eql(u8, &receipt.descriptor, &m.descriptor.digest)) continue;
                const held = try m.retain();
                errdefer held.release();
                try self.maps.append(a, .{
                    .file = receipt.files[0],
                    .descriptor = m.descriptor,
                    .map = held,
                });
            }
        }
        var it = source.native().iterator();
        while (it.next()) |p| {
            if (p.files.namespace != .borrowed) continue;
            if (!isCleanPart(p)) continue;
            const receipt = (try p.provenance.registration.acquire(io)) orelse continue;
            defer receipt.release();
            if (receipt.store != store) continue;
            const files = try a.dupe([32]u8, receipt.files);
            errdefer a.free(files);
            const held = try @constCast(p).retain();
            errdefer held.release();
            try self.parts.append(a, .{
                .id = p.id,
                .descriptor_digest = receipt.descriptor,
                .files = files,
                .part = held,
            });
        }
        return self;
    }

    pub fn deinit(self: *ReuseHandles) void {
        for (self.maps.items) |item| item.map.release();
        self.maps.deinit(self.allocator);
        for (self.parts.items) |item| {
            item.part.release();
            self.allocator.free(item.files);
        }
        self.parts.deinit(self.allocator);
        self.* = undefined;
    }

    fn findMap(self: *const ReuseHandles, stored: StoredMap) ?*maps.Map {
        for (self.maps.items) |item| {
            if (std.mem.eql(u8, &item.file, &stored.file) and std.meta.eql(item.descriptor, stored.descriptor)) {
                return item.map;
            }
        }
        return null;
    }

    fn findPart(self: *const ReuseHandles, native_part: Native, schema: *const Schema) ?*Part {
        for (self.parts.items) |item| {
            if (!std.mem.eql(u8, &item.id, &native_part.id)) continue;
            if (!std.mem.eql(u8, &item.descriptor_digest, &native_part.descriptor.digest)) continue;
            if (item.files.len != native_part.files.len) continue;
            var all_match = true;
            for (item.files, native_part.files) |a_id, b_id| {
                if (!std.mem.eql(u8, &a_id, &b_id)) {
                    all_match = false;
                    break;
                }
            }
            if (!all_match) continue;
            if (!std.meta.eql(item.part.base.schemaBinding().fingerprint(), schema.native.fingerprint())) continue;
            if (item.part.key_field != schema.key_field or !std.mem.eql(u8, item.part.key_order.namespace(), schema.kind)) continue;
            return item.part;
        }
        return null;
    }
};
fn storedRunsDigest(runs: []const StoredMap) [32]u8 {
    var h = Hash.init(.{});
    h.update("burnish-csr-runs-v1");
    for (runs) |item| h.update(&item.descriptor.digest);
    return h.finalResult();
}
fn openRunsDigest(runs: ?*const Runs) [32]u8 {
    var h = Hash.init(.{});
    h.update("burnish-csr-runs-v1");
    if (runs) |r| for (r.maps) |m| h.update(&m.descriptor.digest);
    return h.finalResult();
}
fn dependencies(a: A, meta: Metadata) ![][32]u8 {
    var list: std.ArrayList([32]u8) = .empty;
    errdefer list.deinit(a);
    for (meta.maps) |runs| for (runs) |item| try list.append(a, item.file);
    for (meta.native) |part| {
        if (part.files.len != part.descriptor.files.len) return error.InvalidImage;
        try list.appendSlice(a, part.files);
    }
    if (meta.csr) |csr| try list.append(a, csr.file);
    return list.toOwnedSlice(a);
}

/// One serialized checkpoint IO. Only changed/unregistered component bytes
/// are written. The head is replaced after all file and directory barriers.
pub fn save(environment: *envs.Environment, context: Context, directory: std.Io.Dir, book: *account.Account, image: *const gen.Generation, covered: u64, canonical_index: u64, buffer: []u8, cancelled: ?*const std.atomic.Value(bool)) !void {
    try check(cancelled);
    if (buffer.len == 0) return error.EmptyIOBuffer;
    const a = environment.allocator;
    const io = environment.io;
    if (context.scope != image.binding().scope or covered < image.binding().cut) return error.WrongCheckpointCut;
    const input = try search.Input.capture(environment, image);
    defer input.release();
    var reuse = try ReuseSet.open(a, context, directory, image.binding());
    defer if (reuse) |*previous| previous.deinit();
    var registrations: std.ArrayList(Registration) = .empty;
    defer {
        for (registrations.items) |item| if (item.receipt) |receipt| receipt.release();
        registrations.deinit(a);
    }
    var plan = try search.Plan.createRestart(environment, input);
    defer plan.deinit();
    var output: ?*search.Output = null;
    defer if (output) |out| out.destroy();
    if (!plan.isEmpty()) {
        var nonce: [16]u8 = undefined;
        try io.randomSecure(&nonce);
        var temp: [96]u8 = undefined;
        const temporary = try std.fmt.bufPrint(&temp, "search-output-{s}", .{std.fmt.bytesToHex(nonce, .lower)});
        output = try plan.write(directory, temporary, book, buffer);
    }
    var csr_wire: ?[]u8 = null;
    defer if (csr_wire) |wire| a.free(wire);
    var bundle = component_bundle.Bundle{ .allocator = a, .store = context.store, .buffer = buffer, .cancelled = cancelled };
    defer bundle.deinit();
    var native: std.ArrayList(Native) = .empty;
    defer {
        for (native.items) |part| a.free(part.files);
        native.deinit(a);
    }
    var iter = input.native().iterator();
    var exported: usize = 0;
    while (iter.next()) |part| {
        const result = if (output) |out|
            (if (exported < out.exports.items.len and std.mem.eql(u8, &out.exports.items[exported].part, &part.id)) out.exports.items[exported] else null)
        else
            null;
        const inventory = try bundle.capture(if (result) |item| item.result.base() else part.base);
        const descriptor = bundle.descriptor(inventory);
        const ids = try a.alloc([32]u8, descriptor.files.len);
        var ids_owned = true;
        defer if (ids_owned) a.free(ids);
        const registration = if (result == null) try part.provenance.registration.acquire(io) else null;
        defer if (registration) |receipt| receipt.release();
        const prior = if (registration != null and reuse != null) reuse.?.nativeMatch(registration.?, part.id, descriptor) else null;
        for (descriptor.files, 0..) |_, ordinal| {
            try check(cancelled);
            if (prior) |previous| {
                ids[ordinal] = try bundle.hold(try context.store.protect(previous.files[ordinal]));
                continue;
            }
            ids[ordinal] = try bundle.addFile(inventory, ordinal);
        }
        if (prior == null and result == null) {
            const receipt = try receipts.Receipt.create(part.provenance.environment.?.allocator(), context.store, descriptor.digest, ids);
            errdefer receipt.release();
            try registrations.append(a, .{ .slot = &part.provenance.registration, .receipt = receipt });
        }
        try native.append(a, .{ .id = part.id, .descriptor = descriptor, .files = ids });
        ids_owned = false;
        if (result != null) exported += 1;
    }
    const new_native_bytes = bundle.missing_bytes;
    var new_map_bytes: [roles.len]u64 = @splat(0);
    var stored: [roles.len][]StoredMap = undefined;
    var stored_count: usize = 0;
    defer for (stored[0..stored_count]) |runs| a.free(runs);
    var prepared: std.ArrayList(*@import("block_integrity.zig").Index) = .empty;
    defer {
        for (prepared.items) |index| index.destroy();
        prepared.deinit(a);
    }
    for (roles, &stored, 0..) |role, *value, ordinal| {
        const map = if (output) |out| out.maps[ordinal] else null;
        const runs = map orelse input.map(role).backing() orelse return error.IncompleteImage;
        value.* = try a.alloc(StoredMap, runs.maps.len);
        stored_count += 1;
        for (runs.maps, value.*) |current, *stored_map| {
            const registration = try current.registration.acquire(io);
            defer if (registration) |receipt| receipt.release();
            const prior = if (registration != null and reuse != null) reuse.?.mapMatch(registration.?, role, current.descriptor) else null;
            const checksums: []const u32 = if (prior) |previous|
                previous.checksums
            else if (current.verification) |proof|
                proof.checksums
            else blk: {
                const owned = if (current.mappedBytes()) |mem|
                    try @import("block_integrity.zig").Index.captureMapped(a, current.descriptor.digest, mem)
                else
                    try @import("block_integrity.zig").Index.captureBuilt(a, current.io, current.pagedFile().?, current.descriptor.plan.bytes, buffer);
                errdefer owned.destroy();
                try prepared.append(a, owned);
                break :blk owned.checksums;
            };
            const missing_before = bundle.missing_bytes;
            const id = if (prior) |previous| try bundle.hold(try context.store.protect(previous.file)) else try bundle.addMap(current);
            new_map_bytes[ordinal] += bundle.missing_bytes - missing_before;
            if (prior == null) {
                const receipt = try receipts.Receipt.create(current.allocator, context.store, current.descriptor.digest, &.{id});
                errdefer receipt.release();
                try registrations.append(a, .{ .slot = &current.registration, .receipt = receipt });
            }
            stored_map.* = .{ .descriptor = current.descriptor, .file = id, .checksums = checksums };
        }
    }
    const rev_idx = @backingInt(maps.Role.reverse) - 1;
    const src_idx = @backingInt(maps.Role.sources) - 1;
    const ent_idx = @backingInt(maps.Role.entities) - 1;
    const rev_dig = storedRunsDigest(stored[rev_idx]);
    const src_dig = storedRunsDigest(stored[src_idx]);
    const ent_dig = storedRunsDigest(stored[ent_idx]);
    var stored_csr: ?StoredCsr = null;
    if (reuse) |*previous_set| if (previous_set.csrMatch(rev_dig, src_dig, ent_dig)) |prev_csr| {
        const held_id = try bundle.hold(try context.store.protect(prev_csr.file));
        stored_csr = .{ .file = held_id, .bytes = prev_csr.bytes, .reverse_digest = rev_dig, .sources_digest = src_dig, .entities_digest = ent_dig };
    };
    const maps_unchanged = if (output) |out| (out.maps[rev_idx] == null and out.maps[src_idx] == null and out.maps[ent_idx] == null) else true;
    if (stored_csr == null and maps_unchanged) {
        if (image.currentCsr()) |csr| {
            if (csr.matchesExactDiskRuns(image.relations(), image.entities())) {
                if (csr.serialize(a)) |wire| {
                    csr_wire = wire;
                    const cid = try bundle.addBytes(wire);
                    stored_csr = .{ .file = cid, .bytes = wire.len, .reverse_digest = rev_dig, .sources_digest = src_dig, .entities_digest = ent_dig };
                } else |_| {}
            }
        }
    }
    const meta = Metadata{ .identity = context.identity, .binding = image.binding(), .covered = covered, .source_first = null, .canonical_index = canonical_index, .body_refs_digest = context.body_refs_digest, .min_expires_at_ms = image.minExpiresAtMs(), .documents = image.statistics().documents, .statistics_version = image.statistics().version, .relations_next_epoch = image.relations().next_epoch, .relations_has_retired_sources = image.relations().has_retired_sources, .relations_has_edge_deletes = image.relations().has_edge_deletes, .maps = stored, .native = native.items, .csr = stored_csr };
    const encoded = try encodeMetadata(a, meta);
    defer a.free(encoded);
    var header: [header_bytes]u8 = undefined;
    @memcpy(header[0..8], image_magic);
    std.mem.writeInt(u64, header[8..16], encoded.len, .little);
    std.mem.writeInt(u64, header[16..24], context.scope, .little);
    @memcpy(header[24..56], &context.identity);
    std.mem.writeInt(u32, header[56..60], std.hash.Crc32.hash(header[0..56]), .little);
    var hash = Hash.init(.{});
    hash.update(&header);
    hash.update(encoded);
    const id = hash.finalResult();
    const previous = try head(directory, io, context.scope);
    if (previous) |old| if (std.mem.eql(u8, &old, &id)) {
        if (reuse) |*authenticated| if (std.mem.eql(u8, &authenticated.root.digest(), &id)) {
            publishRegistrations(registrations.items, io);
            return;
        };
        var current = context.store.acquire(id) catch |err| switch (err) {
            error.ArtifactMissing, error.ArtifactUnavailable => null,
            else => return err,
        };
        if (current) |*held| {
            defer held.deinit() catch |err| std.log.err("current image close: {s}", .{@errorName(err)});
            const checked = try readMetadata(a, context.store, held.file, id);
            checked.deinit();
            publishRegistrations(registrations.items, io);
            return;
        }
    };
    var space = bundle.materialize(header.len + encoded.len) catch |err| {
        if (err == error.ArtifactCapacity) {
            std.log.warn("search image bundle refused scope={d} new_native_bytes={d} manifest_bytes={d} missing_body_bytes={d}", .{ context.scope, new_native_bytes, header.len + encoded.len, bundle.missing_bytes });
            for (roles, new_map_bytes) |role, bytes| if (bytes != 0) {
                std.log.warn("search image missing map scope={d} role={s} bytes={d}", .{ context.scope, @tagName(role), bytes });
            };
        }
        return err;
    };
    defer space.deinit();
    var preserved = false;
    var manifest = try space.receiveImage(header.len + encoded.len);
    defer manifest.deinit() catch |err| std.log.err("image manifest cleanup: {s}", .{@errorName(err)});
    try manifest.write(&header);
    try manifest.write(encoded);
    var root = try manifest.finishStagedProtected(id);
    defer {
        // The producer's own claim must end before it retires an unpublished
        // image. The receiving lease keeps the file alive through cleanup.
        root.deinit();
        if (!preserved) context.store.retire(id) catch |err| std.log.err("image unpublished cleanup: {s}", .{@errorName(err)});
    }
    // Single volume-level directory barrier commits staged bodies and
    // `image-<id>` before updating `restart-<scope>`.
    try context.store.syncDirectory();
    const ids = try dependencies(a, meta);
    defer a.free(ids);
    try context.store.bindFiles(id, ids);
    try check(cancelled);
    var head_buffer: [96]u8 = undefined;
    const head_path = try name(context.scope, &head_buffer);
    var pending_buffer: [144]u8 = undefined;
    const pending = try std.fmt.bufPrint(&pending_buffer, "{s}.partial", .{head_path});
    const file = try directory.createFile(io, pending, .{ .exclusive = true });
    defer file.close(io);
    defer directory.deleteFile(io, pending) catch {};
    try file.writePositionalAll(io, &id, 0);
    try barrier.file(io, file);
    try check(cancelled);
    try directory.rename(pending, directory, head_path, io);
    preserved = true;
    try barrier.directory(io, directory);
    publishRegistrations(registrations.items, io);
    if (reuse) |*previous_set| previous_set.deinit();
    reuse = null;
    if (previous) |old| if (!std.mem.eql(u8, &old, &id)) try context.store.retire(old);
}
fn installBacking(builder: *gen.Builder, role: maps.Role, runs: *Runs) void {
    switch (role) {
        .entities => builder.entities.keys = RunMap.fromOwnedBacking(runs),
        .forward => builder.relations.forward = RunMap.fromOwnedBacking(runs),
        .reverse => builder.relations.reverse = RunMap.fromOwnedBacking(runs),
        .sources => builder.relations.sources = RunMap.fromOwnedBacking(runs),
        .lexical_fields => builder.statistics.fields = RunMap.fromOwnedBacking(runs),
        .lexical_terms => builder.statistics.terms = TermTable.fromOwnedBacking(runs),
        .sparse_documents => builder.statistics.sparse.documents = RunMap.fromOwnedBacking(runs),
        .sparse_dimensions => builder.statistics.sparse.dimensions = RunMap.fromOwnedBacking(runs),
        .addresses => builder.native.mapping = RunMap.fromOwnedBacking(runs),
    }
}

fn readMetadata(a: A, store: *artifacts.Store, file: std.Io.File, expected: [32]u8) !ParsedMetadata {
    const io = store.io;
    const size = try file.length(io);
    if (size < header_bytes or size > store.capacity()) return error.InvalidImage;
    var header: [header_bytes]u8 = undefined;
    if (try file.readPositionalAll(io, &header, 0) != header.len or !validHeader(&header)) return error.InvalidImage;
    const length = std.math.cast(usize, std.mem.readInt(u64, header[8..16], .little)) orelse return error.InvalidImage;
    if (length != size - header.len) return error.InvalidImage;
    const bytes = try a.alloc(u8, length);
    defer a.free(bytes);
    if (try file.readPositionalAll(io, bytes, header.len) != bytes.len) return error.TruncatedImage;
    var hash = Hash.init(.{});
    hash.update(&header);
    hash.update(bytes);
    if (!std.mem.eql(u8, &hash.finalResult(), &expected)) return error.CorruptImage;
    const parsed = decodeMetadata(a, bytes) catch |err| switch (err) {
        error.OutOfMemory => return err,
        else => return error.InvalidImage,
    };
    errdefer parsed.deinit();
    const meta = parsed.value;
    if (!std.mem.eql(u8, &meta.identity, header[24..56]) or meta.binding.scope != std.mem.readInt(u64, header[16..24], .little) or meta.covered < meta.binding.cut or meta.statistics_version > meta.binding.cut) return error.InvalidImage;
    for (roles, meta.maps) |role, runs| {
        if (runs.len == 0 or runs.len > Runs.capacity) return error.InvalidImage;
        for (runs, 0..) |map, i| {
            const descriptor = map.descriptor;
            if (descriptor.role != role or !std.mem.eql(u8, &descriptor.binding.schema, &meta.binding.schema) or descriptor.binding.scope != meta.binding.scope or descriptor.binding.cut > meta.binding.cut or descriptor.plan.bytes == 0) return error.InvalidImage;
            if (i != 0 and descriptor.binding.cut > runs[i - 1].descriptor.binding.cut) return error.InvalidImage;
            for (runs[0..i]) |earlier| if (std.mem.eql(u8, &earlier.file, &map.file)) return error.InvalidImage;
        }
        for (runs) |item| if (item.checksums.len != try @import("block_integrity.zig").Index.count(item.descriptor.plan.bytes)) return error.InvalidImage;
    }
    for (meta.native) |part| if (part.files.len != part.descriptor.files.len) return error.InvalidImage;
    return parsed;
}
/// Open an immutable HLC-stamped `BRIMAGE7` + `BRCSR002` shard restart image
/// directly from `context.store` with ZERO legacy `Retention.Registry` or
/// monolithic `Canonical Base` dependency.
pub fn openHlc(environment: *envs.Environment, context: Context, directory: std.Io.Dir, book: *account.Account, schema: *Schema) !?Restored {
    return openHlcWithReuse(environment, context, directory, book, schema, null);
}

fn deleteHead(directory: std.Io.Dir, io: std.Io, scope: u64) void {
    var buffer: [96]u8 = undefined;
    const head_name = name(scope, &buffer) catch return;
    directory.deleteFile(io, head_name) catch {};
}

/// Like `openHlc`, retaining unchanged already-`Store`-backed maps and native
/// parts directly from `reuse_handles` in O(1) instead of reopening/re-verifying them.
pub fn openHlcWithReuse(environment: *envs.Environment, context: Context, directory: std.Io.Dir, book: *account.Account, schema: *Schema, reuse_handles: ?*const ReuseHandles) !?Restored {
    const digest = head(directory, environment.io, context.scope) catch |err| {
        if (reconstructible(err)) {
            std.log.warn("discarding corrupt restart head scope={d}: {s}", .{ context.scope, @errorName(err) });
            deleteHead(directory, environment.io, context.scope);
            return null;
        }
        return err;
    } orelse return null;
    return openImage(environment, digest, context, directory, book, schema, reuse_handles) catch |err| {
        if (reconstructible(err)) {
            std.log.warn("discarding reconstructible restart image scope={d}: {s}", .{ context.scope, @errorName(err) });
            context.store.retire(digest) catch |failure| std.log.err("invalid image retirement: {s}", .{@errorName(failure)});
            deleteHead(directory, environment.io, context.scope);
            return null;
        }
        return err;
    };
}
fn openImage(environment: *envs.Environment, digest: [32]u8, context: Context, directory: std.Io.Dir, book: *account.Account, schema: *Schema, reuse_handles: ?*const ReuseHandles) !?Restored {
    const a = environment.allocator;
    const io = environment.io;
    const started = std.Io.Clock.awake.now(io).nanoseconds;
    _ = directory;
    var lease = context.store.acquire(digest) catch |err| switch (err) {
        error.ArtifactMissing, error.ArtifactUnavailable => return null,
        else => return err,
    };
    defer lease.deinit() catch |err| std.log.err("image manifest close: {s}", .{@errorName(err)});
    const parsed = try readMetadata(a, context.store, lease.file, digest);
    defer parsed.deinit();
    const meta = parsed.value;
    if (!std.mem.eql(u8, &meta.identity, &context.identity) or meta.binding.scope != context.scope or !std.mem.eql(u8, &meta.binding.schema, &schema.fingerprint)) return error.StaleRestart;
    if (!std.mem.eql(u8, &meta.binding.stats, &gen.statisticsStamp(schema.fingerprint, meta.binding.scope, meta.statistics_version))) return error.InvalidImage;
    const ids = try dependencies(a, meta);
    defer a.free(ids);
    try context.store.bindFiles(digest, ids);
    var builder = try gen.Builder.create(environment, meta.binding.scope, schema, null);
    defer builder.deinit();
    var mapped_bytes: u64 = 0;
    for (meta.maps) |runs| for (runs) |map| {
        if (reuse_handles) |rh| if (rh.findMap(map) != null) continue;
        mapped_bytes = try std.math.add(u64, mapped_bytes, map.descriptor.plan.bytes);
    };
    for (meta.native) |part| {
        if (reuse_handles) |rh| if (rh.findPart(part, schema) != null) continue;
        for (part.descriptor.files) |file| {
            mapped_bytes = try std.math.add(u64, mapped_bytes, file.bytes);
        }
    }
    var reservation: ?account.Reservation = try book.reserve(.{ .mapping = mapped_bytes });
    defer account.Reservation.release(&reservation);
    var map_ns: i96 = 0;
    var native_ns: i96 = 0;
    var map_cpu_ns: ?u64 = 0;
    var native_cpu_ns: ?u64 = 0;
    var maps_reused: u64 = 0;
    var native_reused: u64 = 0;
    for (roles, meta.maps) |role, stored_runs| {
        var opened: [Runs.capacity]*maps.Map = undefined;
        var opened_count: usize = 0;
        defer for (opened[0..opened_count]) |map| map.release();
        for (stored_runs) |stored| {
            if (reuse_handles) |rh| if (rh.findMap(stored)) |existing| {
                opened[opened_count] = try existing.retain();
                opened_count += 1;
                maps_reused += 1;
                continue;
            };
            const before = std.Io.Clock.awake.now(io).nanoseconds;
            const cpu_before = @import("../../runtime/observation/cpu.zig").read();
            const descriptor = stored.descriptor;
            var charge: ?account.Reservation = try reservation.?.split(.{ .mapping = descriptor.plan.bytes });
            defer account.Reservation.release(&charge);
            const mapped = try openMap(environment, context.store, stored.file, descriptor, stored.checksums, &charge);
            opened[opened_count] = mapped;
            opened_count += 1;
            map_ns += std.Io.Clock.awake.now(io).nanoseconds - before;
            map_cpu_ns = if (map_cpu_ns) |total| if (@import("../../runtime/observation/cpu.zig").finish(cpu_before)) |elapsed| total + elapsed else null else null;
        }
        installBacking(&builder, role, try Runs.create(a, opened[0..opened_count]));
    }
    builder.relations.next_epoch = @max(meta.relations_next_epoch, 1);
    builder.relations.has_retired_sources = meta.relations_has_retired_sources;
    builder.relations.has_edge_deletes = meta.relations_has_edge_deletes;
    var csr_bytes_loaded: u64 = 0;
    var csr_ns: i96 = 0;
    if (meta.csr) |sc| {
        const rev_dig = openRunsDigest(builder.relations.reverse.disk_runs);
        const src_dig = openRunsDigest(builder.relations.sources.disk_runs);
        const ent_dig = openRunsDigest(builder.entities.keys.disk_runs);
        if (std.mem.eql(u8, &sc.reverse_digest, &rev_dig) and std.mem.eql(u8, &sc.sources_digest, &src_dig) and std.mem.eql(u8, &sc.entities_digest, &ent_dig)) {
            const before = std.Io.Clock.awake.now(io).nanoseconds;
            blk_csr: {
                var csr_lease = context.store.acquire(sc.file) catch |err| {
                    if (!reconstructible(err)) return err;
                    break :blk_csr;
                };
                defer csr_lease.deinit() catch |err| std.log.err("csr artifact close: {s}", .{@errorName(err)});
                if (sc.bytes != csr_lease.entry.bytes) break :blk_csr;
                const clen = std.math.cast(usize, sc.bytes) orelse break :blk_csr;
                const wire = try a.alloc(u8, clen);
                defer a.free(wire);
                const n_read = csr_lease.file.readPositionalAll(io, wire, 0) catch |err| {
                    if (!reconstructible(err)) return err;
                    break :blk_csr;
                };
                if (n_read == clen) {
                    if (DenseReverse.deserialize(a, wire, builder.relations.reverse.disk_runs, builder.relations.sources.disk_runs, builder.entities.keys.disk_runs)) |loaded| {
                        builder.inherited_csr = loaded;
                        csr_bytes_loaded = clen;
                    } else |err| switch (err) {
                        error.CorruptCsr => std.log.warn("restored csr skipped scope={d}: {s}", .{ context.scope, @errorName(err) }),
                        else => return err,
                    }
                }
            }
            csr_ns = std.Io.Clock.awake.now(io).nanoseconds - before;
        }
    }
    var verified: u64 = 0;
    for (meta.native) |part| {
        if (reuse_handles) |rh| if (rh.findPart(part, schema)) |existing| {
            if (builder.native.hasPart(part.id)) return error.DuplicateRestartPart;
            try builder.native.setPart(a, existing);
            native_reused += 1;
            continue;
        };
        const before = std.Io.Clock.awake.now(io).nanoseconds;
        const cpu_before = @import("../../runtime/observation/cpu.zig").read();
        const opened = try StoreNativeResolver.openNative(environment, context.store, part.descriptor, part.files);
        const owner = opened.files;
        defer owner.release() catch unreachable;
        var dir = try Directory.fromResolver(a, io, opened.resolver.segmentResolver());
        dir.paged_blocks = encrypted_io.EncryptedStorageIo.isEncryptedIo(io);
        defer dir.close();
        var part_bytes: u64 = 0;
        // This local manifest was adopted from authenticated builder output.
        // Core owns native CRC/layout validation; do not precede it with a
        // second whole-file SHA scan of the same immutable local bytes.
        for (part.descriptor.files) |file| part_bytes = try std.math.add(u64, part_bytes, file.bytes);
        var charge: ?account.Reservation = try reservation.?.split(.{ .mapping = part_bytes });
        defer account.Reservation.release(&charge);
        try owner.charge(&charge);
        const base = try core.openExportedBase(a, .{ .directory = &dir }, part.descriptor, schema.native.borrow().providers.items);
        defer base.release();
        verified = try std.math.add(u64, verified, part_bytes);
        if (!std.meta.eql(base.schemaBinding().fingerprint(), schema.native.fingerprint())) return error.InvalidRestartSchema;
        const restored = try Part.restore(environment, owner, part.id, base, .{ .field = schema.key_field, .namespace = schema.kind });
        defer restored.release();
        restored.provenance.registration.install(io, try receipts.Receipt.create(restored.provenance.environment.?.allocator(), context.store, part.descriptor.digest, part.files));
        if (builder.native.hasPart(part.id)) return error.DuplicateRestartPart;
        try builder.native.setPart(a, restored);
        native_ns += std.Io.Clock.awake.now(io).nanoseconds - before;
        native_cpu_ns = if (native_cpu_ns) |total| if (@import("../../runtime/observation/cpu.zig").finish(cpu_before)) |elapsed| total + elapsed else null else null;
    }
    builder.cursor = meta.binding.cut;
    builder.content = meta.binding.content;
    builder.min_expires_at_ms = meta.min_expires_at_ms;
    builder.statistics.documents = meta.documents;
    builder.statistics.version = meta.statistics_version;
    const image = try builder.finishRestored(.{ .binding = meta.binding });
    errdefer image.release();
    if (!std.meta.eql(image.binding(), meta.binding)) return error.InvalidImage;
    std.log.info("search image opened scope={d} direct_bytes={d} native_verified_bytes={d} copied_bytes=0 elapsed_ns={d} map_open_ns={d} native_open_ns={d} csr_bytes={d} csr_open_ns={d} map_cpu_ns={?d} native_cpu_ns={?d} maps_reused={d} native_reused={d}", .{ context.scope, mapped_bytes, verified, std.Io.Clock.awake.now(io).nanoseconds - started, map_ns, native_ns, csr_bytes_loaded, csr_ns, map_cpu_ns, native_cpu_ns, maps_reused, native_reused });
    return .{ .image = image, .covered = meta.covered, .canonical_index = meta.canonical_index, .body_refs_digest = meta.body_refs_digest };
}
/// Before capacity eviction: restore every manifest's leaf ownership. These
/// are local derived files; malformed images never authorize source deletion.
pub fn classifyStartup(store: *artifacts.Store) !void {
    try cleanLegacyAliases(store);
    var directory = try store.directory.openDir(store.io, ".", .{ .iterate = true });
    defer directory.close(store.io);
    var cursor = directory.iterate();
    while (try cursor.next(store.io)) |entry| {
        if (entry.kind != .file or entry.name.len != 70 or !std.mem.startsWith(u8, entry.name, "image-") or !hex(entry.name[6..])) continue;
        var id: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&id, entry.name[6..]);
        var lease = try store.acquire(id);
        defer lease.deinit() catch |err| std.log.err("image classify close: {s}", .{@errorName(err)});
        const parsed = readMetadata(store.allocator, store, lease.file, id) catch |err| {
            if (!reconstructible(err)) return err;
            std.log.warn("invalid search manifest: {s}", .{@errorName(err)});
            try store.retire(id);
            continue;
        };
        defer parsed.deinit();
        const ids = try dependencies(store.allocator, parsed.value);
        defer store.allocator.free(ids);
        store.bindFiles(id, ids) catch |err| switch (err) {
            error.ArtifactMissing, error.ArtifactUnavailable, error.InvalidArtifactDependency => try store.retire(id),
            else => return err,
        };
    }
}
/// Exclusive startup: discard unadopted stages and obsolete image roots. Body
/// collection follows restored manifest dependencies; unknown data is retained.
pub fn cleanStartup(store: *artifacts.Store, directory: std.Io.Dir, scopes: []const u64) !void {
    const io = store.io;
    var workspace = try directory.openDir(io, ".", .{ .iterate = true });
    defer workspace.close(io);
    var work = workspace.iterate();
    while (try work.next(io)) |entry| {
        if (entry.kind == .directory and std.mem.startsWith(u8, entry.name, "search-output-") and entry.name.len == 46 and hex(entry.name[14..])) try workspace.deleteTree(io, entry.name);
        if (entry.kind == .directory and std.mem.startsWith(u8, entry.name, "native-")) {
            try workspace.deleteTree(io, entry.name);
            continue;
        }
        if (entry.kind != .file or !std.mem.startsWith(u8, entry.name, "restart-")) continue;
        const partial = std.mem.endsWith(u8, entry.name, ".partial");
        const tail = entry.name[8 .. entry.name.len - (if (partial) @as(usize, 8) else 0)];
        const scope = std.fmt.parseInt(u64, tail, 10) catch continue;
        const invalid = if (partial or std.mem.indexOfScalar(u64, scopes, scope) == null) true else bad: {
            _ = head(directory, io, scope) catch |err| switch (err) {
                error.CorruptRestartHead => break :bad true,
                else => return err,
            };
            break :bad false;
        };
        if (invalid) try workspace.deleteFile(io, entry.name);
    }
    var root = try store.directory.openDir(io, ".", .{ .iterate = true });
    defer root.close(io);
    var cursor = root.iterate();
    while (try cursor.next(io)) |entry| {
        if (entry.kind == .directory and std.mem.startsWith(u8, entry.name, "files-") and std.mem.endsWith(u8, entry.name, ".stage") and entry.name.len == 76 and hex(entry.name[6..70])) {
            try root.deleteTree(io, entry.name);
            continue;
        }
        if (entry.kind != .file or entry.name.len != 70 or !std.mem.startsWith(u8, entry.name, "image-") or !hex(entry.name[6..])) continue;
        var id: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&id, entry.name[6..]);
        var lease = store.acquire(id) catch |err| switch (err) {
            error.ArtifactUnavailable, error.ArtifactMissing => continue,
            else => return err,
        };
        defer lease.deinit() catch |err| std.log.err("image collection close: {s}", .{@errorName(err)});
        const parsed = try readMetadata(store.allocator, store, lease.file, id);
        defer parsed.deinit();
        const current = if (std.mem.indexOfScalar(u64, scopes, parsed.value.binding.scope) != null) try head(directory, io, parsed.value.binding.scope) else null;
        if (current) |digest| if (std.mem.eql(u8, &digest, &id)) continue;
        try store.retire(id);
    }
    // A failed writer may have completed a leaf before its manifest. Only our
    // explicitly named, unreferenced body objects are eligible for collection.
    var leaf_cursor = root.iterate();
    while (try leaf_cursor.next(io)) |entry| {
        if (entry.kind == .file and entry.name.len == 69 and std.mem.startsWith(u8, entry.name, "body-") and hex(entry.name[5..])) {
            var id: [32]u8 = undefined;
            _ = try std.fmt.hexToBytes(&id, entry.name[5..]);
            try store.discardUnused(id);
        }
        if (entry.kind == .directory and entry.name.len == 70 and std.mem.startsWith(u8, entry.name, "files-") and hex(entry.name[6..])) {
            var id: [32]u8 = undefined;
            _ = try std.fmt.hexToBytes(&id, entry.name[6..]);
            var lease = store.acquire(id) catch |err| switch (err) {
                error.ArtifactMissing, error.ArtifactUnavailable => {
                    try root.deleteTree(io, entry.name);
                    continue;
                },
                else => return err,
            };
            try lease.deinit();
        }
    }
}
fn hex(bytes: []const u8) bool {
    for (bytes) |byte| if (!std.ascii.isHex(byte)) return false;
    return true;
}
fn check(cancelled: ?*const std.atomic.Value(bool)) !void {
    if (cancelled) |value| if (value.load(.acquire)) return error.ObservationCancelled;
}
fn validHeader(bytes: *const [header_bytes]u8) bool {
    return std.mem.eql(u8, bytes[0..8], image_magic) and std.mem.readInt(u32, bytes[56..60], .little) == std.hash.Crc32.hash(bytes[0..56]);
}

test "restart reconstruction excludes resource cancellation and operational failures" {
    for ([_]anyerror{ error.CorruptRestartHead, error.CorruptRestartPath, error.InvalidImage, error.CorruptMap, error.CorruptImageFile, error.StaleRestart, error.FileNotFound }) |err|
        try std.testing.expect(reconstructible(err));
    for ([_]anyerror{ error.OutOfMemory, error.ObservationCancelled, error.ArtifactCapacityExceeded, error.InputOutput, error.AccessDenied, error.AnalyzerProviderNotFound }) |err|
        try std.testing.expect(!reconstructible(err));
}

test "openHlc discards corrupt restart head and corrupt/stale derived images instead of aborting boot" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const env = try envs.Environment.create(a, io, null);
    defer env.destroy() catch unreachable;
    const store = try artifacts.Store.open(a, io, tmp.dir);
    defer store.close();
    const book = try account.Account.create(env, .{ .disk = 16 << 20 });
    defer book.release();
    var def = @import("wimble_kernel").model.schema.Schema.init(a);
    defer def.deinit();
    _ = try def.addField(.{ .name = "title", .type = .text });
    const schema = try Schema.create(env, "item", &def, &.{});
    defer schema.release();
    const rid = identity(@splat(1), 7, 0, std.math.maxInt(u64));
    const ctx = Context{ .store = store, .scope = 7, .identity = rid };

    // 1. Truncated `restart-7` head (`CorruptRestartHead`) -> returns null and unlinks corrupt head.
    {
        const f = try tmp.dir.createFile(io, "restart-7", .{ .truncate = true });
        defer f.close(io);
        try f.writePositionalAll(io, "short-head", 0);
    }
    try std.testing.expect((try openHlc(env, ctx, tmp.dir, book, schema)) == null);
    try std.testing.expectError(error.FileNotFound, tmp.dir.openFile(io, "restart-7", .{}));

    // 2. Corrupt `image-<hex>` payload (`InvalidImage` / `TruncatedImage`) -> retires image, unlinks head, returns null.
    const bad_img = blk_bad: {
        var sp = try store.reserveImage(16);
        defer sp.deinit();
        var w = try sp.receiveImage(16);
        defer w.deinit() catch unreachable;
        try w.write("not-a-valid-img!");
        break :blk_bad try w.finish(null);
    };
    {
        const f = try tmp.dir.createFile(io, "restart-7", .{ .truncate = true });
        defer f.close(io);
        try f.writePositionalAll(io, &bad_img, 0);
    }
    try std.testing.expect((try openHlc(env, ctx, tmp.dir, book, schema)) == null);
    try std.testing.expectError(error.FileNotFound, tmp.dir.openFile(io, "restart-7", .{}));
    try std.testing.expectError(error.ArtifactMissing, store.acquire(bad_img));
}

test "StoreNativeResolver directly resolves Store bodies with zero alias dirs and cleans up retired images" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const environment = try envs.Environment.create(a, io, null);
    defer environment.destroy() catch unreachable;
    const store = try artifacts.Store.open(a, io, tmp.dir);
    defer store.close();
    const native_bytes = "native immutable body";
    var sp = try store.reserveImage(native_bytes.len + 7 + 5);
    defer sp.deinit();
    var write = try sp.receiveBody(native_bytes.len);
    try write.write(native_bytes);
    const body = try write.finish(null);
    try write.deinit();
    var sibling_write = try sp.receiveBody(7);
    try sibling_write.write("sibling");
    const sibling = try sibling_write.finish(null);
    try sibling_write.deinit();
    var image_write = try sp.receiveImage(5);
    try image_write.write("image");
    const image = try image_write.finish(null);
    try image_write.deinit();
    try store.bindFiles(image, &.{ body, sibling });

    const descriptor: core.Descriptor = .{
        .metadata = "",
        .layouts = &.{},
        .input_fingerprint = @splat(0),
        .digest = @splat(0),
        .files = &.{.{ .segment = @splat('a'), .ext = "terms", .bytes = native_bytes.len, .crc32 = 0 }},
    };
    const opened = try StoreNativeResolver.openNative(environment, store, descriptor, &.{body});
    const owner = opened.files;
    var dir = try Directory.fromResolver(a, io, opened.resolver.segmentResolver());
    var dir_open = true;
    defer if (dir_open) dir.close();

    // Retiring the image reclaims the sibling while the resolver's guard keeps `body` alive.
    try store.retire(image);
    try std.testing.expectEqual(@as(u64, native_bytes.len), store.usage().bytes);
    try std.testing.expectError(error.ArtifactMissing, store.acquire(sibling));
    try owner.release();

    // `dir` independently retains the resolver even after `owner` is released.
    var sf = try dir.openSegmentFile(&descriptor.files[0].segment, "terms");
    defer sf.close();
    var bytes: [native_bytes.len]u8 = undefined;
    try std.testing.expectEqual(bytes.len, try sf.readPositionalAll(&bytes, 0));
    try std.testing.expectEqualStrings(native_bytes, &bytes);
    var link_buf: [128]u8 = undefined;
    const ls = dir.linkSource(&descriptor.files[0].segment, "terms", &link_buf) orelse return error.TestUnexpectedResult;
    try std.testing.expect(std.mem.startsWith(u8, ls.sub_path, "body-"));

    dir.close();
    dir_open = false;
    try std.testing.expectEqual(@as(u64, 0), store.usage().bytes);

    // Invalid path setup releases every acquired protection and collects unused bodies.
    const invalid: core.Descriptor = .{
        .metadata = "",
        .layouts = &.{},
        .input_fingerprint = @splat(0),
        .digest = @splat(0),
        .files = &.{.{ .segment = @splat('a'), .ext = "../escape", .bytes = 1, .crc32 = 0 }},
    };
    var fail_sp = try store.reserveImage(1);
    defer fail_sp.deinit();
    var failed_write = try fail_sp.receiveBody(1);
    try failed_write.write("x");
    const failed_body = try failed_write.finish(null);
    try failed_write.deinit();
    try std.testing.expectError(error.CorruptRestartPath, StoreNativeResolver.openNative(environment, store, invalid, &.{failed_body}));
    try std.testing.expectEqual(@as(u64, 0), store.usage().bytes);
}

test "cleanLegacyAliases removes old read-native-* dirs while preserving unknown dirs" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const store = try artifacts.Store.open(a, io, tmp.dir);
    defer store.close();
    const alias_name = legacy_alias_prefix ++ "0123456789abcdef0123456789abcdef";
    try tmp.dir.createDir(io, alias_name, .default_dir);
    var aliases = try tmp.dir.openDir(io, alias_name, .{});
    const dummy = try aliases.createFile(io, "file", .{});
    dummy.close(io);
    aliases.close(io);
    try tmp.dir.createDir(io, legacy_alias_prefix ++ "user", .default_dir);
    try cleanLegacyAliases(store);
    try std.testing.expectError(error.FileNotFound, tmp.dir.openDir(io, alias_name, .{}));
    var unknown = try tmp.dir.openDir(io, legacy_alias_prefix ++ "user", .{});
    unknown.close(io);
}
