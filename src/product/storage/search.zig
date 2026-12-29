//! Frozen search cut -> immutable files -> equivalent generation with suffix.
//! Planning/IO/rebase run on workers. Publication authority and WAL coverage
//! are deliberately absent from this local, derived-file owner.
const std = @import("std");
const envs = @import("../../runtime/environment.zig");
const gen = @import("../read/generation.zig");
const RunMap = @import("../read/run_map.zig").RunMap;
const maps = @import("map.zig");
const Runs = @import("map_runs.zig").Runs;
const account = @import("../native/account.zig");
const Files = @import("../native/files.zig").Files;
const Part = @import("../native/part.zig").Part;
const export_plan = @import("wimble_kernel").index.checkpoint.plan;
const export_values = @import("wimble_kernel").index.checkpoint.@"export";
const Directory = @import("wimble_kernel").index.catalog.directory.Directory;
const Budget = @import("../../runtime/budget.zig").Budget;
const roles = std.enums.values(maps.Role);
pub const Input = @import("search_input.zig").Input;
const RoleStore = @import("search_input.zig").RoleStore;
const builderMap = @import("search_input.zig").builderMap;
const mapOf = @import("search_input.zig").mapOf;
const relocation = @import("../native/relocation.zig");
const native_image = @import("../native/image.zig");
const term_stats = @import("../read/term_stats.zig");
const compact = @import("wimble_kernel").index.checkpoint.compact;
const Snapshot = @import("wimble_kernel").index.read.query_snapshot.Snapshot;
const Native = struct { captured: []const *const Part, plan: ?*export_plan.ExportPlan, key_heap: usize };
const Mode = enum { tier_compact, restart };

fn exportMapping(usage: export_plan.Usage) u64 {
    // Core reports input + output simultaneously. Input's file leases already
    // charge native_bytes to this same account; reserve only the additional
    // mapping bound here, including the temporary ledger allowance.
    return usage.simultaneous_mapping_bytes_bound - usage.native_bytes;
}

fn replacementKeyHeap(parts: []const *const Part) !usize {
    var documents: usize = 0;
    var bytes: usize = 0;
    for (parts) |part| {
        for (part.base.layouts()) |layout| documents = try std.math.add(usize, documents, layout.docs);
        bytes = try std.math.add(usize, bytes, part.key_order.nativeKeyBytes() orelse return error.InvalidNativeKeyOrder);
    }
    // Compaction drops rows; exported addresses keep them. Captured physical
    // keys bound either output without estimating a deletion/merge ratio.
    return std.math.add(usize, try @import("../native/key_order.zig").Order.nativeKeysHeapBound(parts[0].key_field, documents, bytes, parts[0].key_order.namespace().len), Part.freshOwnerHeapBytes());
}

pub const Plan = struct {
    const Self = @This();
    const OutputType = Output;
    environment: ?envs.Lease,
    input: *Input,
    maps: [roles.len]?PreparedMap,
    native: std.ArrayList(Native) = .empty,
    needs: account.Needs,
    export_heap: usize = 0,
    restart: bool = false,

    /// Bounded background LSM tier merge (`ZS-264`): when total live parts exceed
    /// `Image.default_max_parts_per_shard`, merges at most one <= 8-part binary size
    /// tier (falling back to the smallest <= 8 live parts across tiers if no single
    /// tier reaches 8) while persisting dirty maps as deltas.
    pub fn createTierCompact(environment: *envs.Environment, input: *Input) !Self {
        return createFor(environment, input, .tier_compact, false);
    }
    pub fn createTierCompactWithPolicy(
        environment: *envs.Environment,
        input: *Input,
        unify_dense_vector: bool,
    ) !Self {
        return createFor(environment, input, .tier_compact, unify_dense_vector);
    }
    /// Inputs for a complete restart transfer. Immutable mapped maps are
    /// retained by Input; only RAM changes need a delta run. The transfer owner
    /// copies those bytes into its durable artifact before these leases end.
    /// Native RAM exports preserve part/layout identity. Unchanged physical
    /// bases stay pinned for direct FileSet capture by the transfer owner.
    pub fn createRestart(environment: *envs.Environment, input: *Input) !Self {
        return createFor(environment, input, .restart, false);
    }
    fn createFor(environment: *envs.Environment, input: *Input, mode: Mode, unify_dense_vector: bool) !Self {
        const restart = mode == .restart;
        var lease: ?envs.Lease = try environment.retain();
        errdefer envs.Lease.release(&lease);
        const held = try input.retain();
        var self = Self{ .environment = lease, .input = held, .maps = @splat(null), .needs = .{}, .restart = restart };
        errdefer {
            self.input.release();
            for (&self.maps) |*map_| if (map_.*) |*m| m.deinit(environment.allocator);
            for (self.native.items) |item| {
                if (item.plan) |plan| plan.destroy();
                environment.allocator.free(item.captured);
            }
            self.native.deinit(environment.allocator);
        }
        const rev_idx = comptime @backingInt(maps.Role.reverse) - 1;
        const src_idx = comptime @backingInt(maps.Role.sources) - 1;
        const expected_schema = input.binding().schema;
        for (roles, 0..) |role, i| {
            const tree = input.map(role);
            // Lightweight schema evolution (`ZS-357`) and O(1) reverse-edge preservation
            // may retain disk-backed runs stamped with the previous schema fingerprint.
            // Force a full map rewrite on the next checkpoint/compaction so persisted
            // `Runs` and `BRIMAGE7` descriptors uniformly carry `expected_schema`.
            const schema_rebound = blk_sr: {
                const runs = tree.backing() orelse break :blk_sr false;
                for (runs.maps) |m| {
                    if (!std.mem.eql(u8, &m.descriptor.binding.schema, &expected_schema)) break :blk_sr true;
                }
                break :blk_sr false;
            };
            const drop_retired_sources = if (role == .sources) blk_drop: {
                const rev_store = input.map(.reverse);
                const rev_empty = !rev_store.hasChanges() and (rev_store.backing() == null or rev_store.backing().?.physicalRecords() == 0);
                const rev_full = rev_empty or (self.maps[rev_idx] != null and self.maps[rev_idx].?.view.prefix == null);
                break :blk_drop rev_full;
            } else false;
            const view = MapView{ .image = input, .role = role, .drop_retired_sources = drop_retired_sources };
            if (!schema_rebound) {
                if (!tree.hasChanges() and tree.backing() != null) continue;
            }
            self.maps[i] = if (schema_rebound) try PreparedMap.create(environment.allocator, view) else try PreparedMap.delta(environment.allocator, view);
            self.needs.disk = try std.math.add(u64, self.needs.disk, self.maps[i].?.plan.bytes);
            self.needs.mapping = try std.math.add(u64, self.needs.mapping, self.maps[i].?.plan.bytes);
        }
        // Coordinated `.reverse` + `.sources` tombstone GC (`ZS-355`):
        // when `.sources` performs a full merge containing >= 50% dead sources (or `.compact`)
        // while `.reverse` still had older disk runs, full-compact `.reverse` in the same
        // atomic `Plan` so stale reverse edges and their dead `.sources` entries drop together.
        if (self.maps[src_idx]) |src_map| {
            if (src_map.view.prefix == null and !src_map.view.drop_retired_sources and src_map.dead_sources > 0) {
                if (src_map.dead_sources * 2 >= src_map.raw_rows) {
                    const a_coord = environment.allocator;
                    var next_rev = try PreparedMap.create(a_coord, .{ .image = input, .role = .reverse });
                    errdefer next_rev.deinit(a_coord);
                    next_rev.write_tier = .compacted;
                    var next_src = try PreparedMap.create(a_coord, .{ .image = input, .role = .sources, .drop_retired_sources = true });
                    errdefer next_src.deinit(a_coord);
                    next_src.write_tier = .compacted;

                    const old_rev_bytes: u64 = if (self.maps[rev_idx]) |old_rev| old_rev.plan.bytes else 0;
                    const old_src_bytes: u64 = self.maps[src_idx].?.plan.bytes;
                    const added_bytes = try std.math.add(u64, next_rev.plan.bytes, next_src.plan.bytes);
                    const next_disk = try std.math.add(u64, self.needs.disk - old_rev_bytes - old_src_bytes, added_bytes);
                    const next_mapping = try std.math.add(u64, self.needs.mapping - old_rev_bytes - old_src_bytes, added_bytes);

                    if (self.maps[rev_idx]) |*old_rev| old_rev.deinit(a_coord);
                    self.maps[src_idx].?.deinit(a_coord);
                    self.maps[rev_idx] = next_rev;
                    self.maps[src_idx] = next_src;
                    self.needs.disk = next_disk;
                    self.needs.mapping = next_mapping;
                }
            }
        }
        const a = environment.allocator;
        // Binary live-document size classes give each completed merge a
        // strictly larger class without over-merging adjacent ingest cohorts.
        // This selects work; actual heap/disk/mapping admission stays separate.
        var tiers: [@bitSizeOf(u64)]std.ArrayList(*const Part) = @splat(.empty);
        defer for (&tiers) |*tier| tier.deinit(a);
        var cursor = input.native().iterator();
        while (cursor.next()) |part| {
            if (mode != .tier_compact) {
                try self.exportPart(environment.allocator, part);
                continue;
            }
            const live = part.liveDocuments();
            if (live == 0) continue;
            try tiers[@import("../native/image.zig").Image.compactionTier(live)].append(a, part);
        }
        const NativeImage = @import("../native/image.zig").Image;
        const max_tier_fanin: usize = 8;
        const addMergeBatch = struct {
            fn run(plan_self: *Self, alloc: std.mem.Allocator, inp: *Input, batch: []const *const Part) !void {
                    const captured = try alloc.dupe(*const Part, batch);
                    const key_heap = replacementKeyHeap(captured) catch |err| {
                        alloc.free(captured);
                        return err;
                    };
                    plan_self.native.append(alloc, .{ .captured = captured, .plan = null, .key_heap = key_heap }) catch |err| {
                        alloc.free(captured);
                        return err;
                    };
                    // Relocation preserves address width and the live key set.
                    // A previously mapped address base still needs replacement.
                    const addr_idx = comptime blk: {
                        for (roles, 0..) |role, index| if (role == .addresses) break :blk index;
                        unreachable;
                    };
                    if (plan_self.maps[addr_idx] != null and plan_self.maps[addr_idx].?.view.prefix != null) {
                        plan_self.needs.disk -= plan_self.maps[addr_idx].?.plan.bytes;
                        plan_self.needs.mapping -= plan_self.maps[addr_idx].?.plan.bytes;
                        plan_self.maps[addr_idx].?.deinit(alloc);
                        plan_self.maps[addr_idx] = null;
                    }
                    if (plan_self.maps[addr_idx] == null) {
                        plan_self.maps[addr_idx] = try PreparedMap.create(alloc, .{ .image = inp, .role = .addresses });
                        plan_self.needs.disk = try std.math.add(u64, plan_self.needs.disk, plan_self.maps[addr_idx].?.plan.bytes);
                        plan_self.needs.mapping = try std.math.add(u64, plan_self.needs.mapping, plan_self.maps[addr_idx].?.plan.bytes);
                    }
                }
            }.run;

            if (mode == .tier_compact) {
                // Bounded 1-wave LSM tier compaction (`ZS-264`):
                // 1) Prefer the smallest binary size tier with >= 8 parts (same-cohort merge).
                // 2) If no single tier reaches 8 parts yet total live parts exceed
                //    `default_max_parts_per_shard`, merge the smallest <= 8 live parts across
                //    tiers so fragmented shards always converge to a small steady-state part count
                //    while bounding single-wave heap/disk overhead to <= 8 parts!
                var selected_tier: ?usize = null;
                var total_live_parts: usize = 0;
                for (tiers, 0..) |tier, ti| {
                    total_live_parts += tier.items.len;
                    if (selected_tier == null and tier.items.len >= NativeImage.default_tier_min_parts) {
                        selected_tier = ti;
                    }
                }

                const dense_vec_compact = NativeImage.hasDenseVectorSchema(input.definition);
                const max_parts = if (dense_vec_compact and !unify_dense_vector)
                    NativeImage.dense_vector_online_max_parts_per_shard
                else
                    NativeImage.maxPartsForSchema(input.definition);
                var merged_dense = false;
                if (dense_vec_compact and total_live_parts >= 2 and (unify_dense_vector or total_live_parts > max_parts)) {
                    // Dense-vector LSM compaction (`ZS-448` / `ZS-471`):
                    // - Geometric mode (`unify_dense_vector == false`): merges delta cohorts
                    //   without absorbing a large HNSW base until deltas >= 25% of that base.
                    // - Idle unify mode (`unify_dense_vector == true`): converges 2+ HNSW
                    //   graphs into 1 unified graph once writes are quiet.
                    var all_live = try std.ArrayList(*const Part).initCapacity(a, total_live_parts);
                    defer all_live.deinit(a);
                    for (tiers) |tier| {
                        for (tier.items) |p| all_live.appendAssumeCapacity(p);
                    }
                    std.mem.sort(*const Part, all_live.items, {}, struct {
                        fn less(_: void, x: *const Part, y: *const Part) bool {
                            const lx = x.liveDocuments();
                            const ly = y.liveDocuments();
                            if (lx != ly) return lx < ly;
                            return std.mem.order(u8, &x.id, &y.id) == .lt;
                        }
                    }.less);
                    const live_counts = try a.alloc(u64, all_live.items.len);
                    defer a.free(live_counts);
                    const frags = try a.alloc(bool, all_live.items.len);
                    defer a.free(frags);
                    for (all_live.items, live_counts, frags) |p, *lc, *fr| {
                        lc.* = p.liveDocuments();
                        fr.* = NativeImage.isPartFragmented(p);
                    }
                    const effective_unify = unify_dense_vector and blk_hnsw: {
                        var hnsw_n: usize = 0;
                        for (live_counts) |lc| if (lc >= NativeImage.dense_vector_hnsw_threshold) {
                            hnsw_n += 1;
                        };
                        break :blk_hnsw hnsw_n >= 2;
                    };
                    if (NativeImage.selectDenseVectorMergeRange(live_counts, frags, effective_unify)) |range| {
                        try addMergeBatch(&self, a, input, all_live.items[range.start..range.end]);
                        for (all_live.items[0..range.start]) |unmerged| try self.exportPart(a, unmerged);
                        for (all_live.items[range.end..]) |unmerged| try self.exportPart(a, unmerged);
                        merged_dense = true;
                    }
                }
                if (merged_dense) {
                    // Handled above.
                } else if (!dense_vec_compact and total_live_parts > max_parts and total_live_parts >= 2) {
                    if (selected_tier) |sti| {
                        const tier = tiers[sti];
                        const take = @min(tier.items.len, max_tier_fanin);
                        try addMergeBatch(&self, a, input, tier.items[0..take]);
                        for (tiers, 0..) |t_items, ti| {
                            const start: usize = if (ti == sti) take else 0;
                            for (t_items.items[start..]) |unmerged| try self.exportPart(a, unmerged);
                        }
                    } else {
                        var all_live = try std.ArrayList(*const Part).initCapacity(a, total_live_parts);
                        defer all_live.deinit(a);
                        for (tiers) |tier| {
                            for (tier.items) |p| all_live.appendAssumeCapacity(p);
                        }
                        std.mem.sort(*const Part, all_live.items, {}, struct {
                            fn less(_: void, x: *const Part, y: *const Part) bool {
                                const lx = x.liveDocuments();
                                const ly = y.liveDocuments();
                                if (lx != ly) return lx < ly;
                                return std.mem.order(u8, &x.id, &y.id) == .lt;
                            }
                        }.less);
                        const take = @min(all_live.items.len, max_tier_fanin);
                        try addMergeBatch(&self, a, input, all_live.items[0..take]);
                        for (all_live.items[take..]) |unmerged| try self.exportPart(a, unmerged);
                    }
                } else {
                    var frag_batch: std.ArrayList(*const Part) = .empty;
                    defer frag_batch.deinit(a);
                    var clean_rest: std.ArrayList(*const Part) = .empty;
                    defer clean_rest.deinit(a);
                    for (tiers) |tier| {
                        for (tier.items) |p| {
                            const live = p.liveDocuments();
                            var physical: u64 = 0;
                            for (p.base.layouts()) |layout| physical += layout.docs;
                            if (frag_batch.items.len < max_tier_fanin and physical >= 16 and live * 2 < physical) {
                                try frag_batch.append(a, p);
                            } else {
                                try clean_rest.append(a, p);
                            }
                        }
                    }
                    if (frag_batch.items.len != 0) {
                        try addMergeBatch(&self, a, input, frag_batch.items);
                        for (clean_rest.items) |unmerged| try self.exportPart(a, unmerged);
                    } else {
                        for (tiers) |tier| {
                            for (tier.items) |unmerged| try self.exportPart(a, unmerged);
                        }
                    }
                }
            }
            // Earlier output key backings stay retained while later items build.
            // Sum their preparation bounds rather than counting only one scratch.
            for (self.native.items) |item| self.export_heap = try std.math.add(usize, self.export_heap, item.key_heap);
            return self;
        }
        fn exportPart(self: *Self, a: std.mem.Allocator, part: *const Part) !void {
            var dirty: std.ArrayList(export_plan.DirtyField) = .empty;
            defer dirty.deinit(a);
            var live_changed = false;
            for (part.base.layouts(), 0..) |layout, ordinal| {
                live_changed = live_changed or part.live.extraDeletedCount(@intCast(ordinal)) != 0;
                for (0..part.base.schemaBinding().borrow().numFields()) |fid| {
                    if (part.values.hasField(@intCast(ordinal), @intCast(fid)))
                        try dirty.append(a, .{ .layout = layout.id, .field = @intCast(fid) });
                }
            }
            if (dirty.items.len == 0 and !live_changed) return;
            const plan = try export_plan.ExportPlan.create(a, part.snapshot, dirty.items);
            errdefer plan.destroy();
            const captured = try a.dupe(*const Part, &.{part});
            errdefer a.free(captured);
            const usage = plan.usage();
            self.needs.disk = try std.math.add(u64, self.needs.disk, usage.output_bytes_bound);
            self.needs.mapping = try std.math.add(u64, self.needs.mapping, exportMapping(usage));
            self.export_heap = @max(self.export_heap, usage.export_heap_bound);
            try self.native.append(a, .{ .captured = captured, .plan = plan, .key_heap = try replacementKeyHeap(captured) });
        }
        pub fn isEmpty(self: *const Self) bool {
            if (self.native.items.len != 0) return false;
            for (self.maps) |m| if (m != null) return false;
            return true;
        }
        pub fn deinit(self: *Self) void {
            for (&self.maps) |*map_| if (map_.*) |*m| m.deinit(self.environment.?.allocator());
            for (self.native.items) |item| {
                if (item.plan) |plan| plan.destroy();
                self.environment.?.allocator().free(item.captured);
            }
            self.native.deinit(self.environment.?.allocator());
            self.input.release();
            envs.Lease.release(&self.environment);
        }
        /// Exclusive new name supplied by the checkpoint owner. No Writer access;
        /// input files remain pinned by the typed export input for the whole job.
        /// The caller's bounded environment pays scratch, old/new metadata and RAM.
        pub fn write(self: *const Self, parent: std.Io.Dir, name: []const u8, book: *account.Account, buffer: []u8) !*OutputType {
            if (buffer.len == 0) return error.EmptyIOBuffer;
            if (name.len == 0 or std.mem.indexOfScalar(u8, name, '/') != null or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return error.InvalidCheckpointName;
            const environment = self.environment.?.environment;
            const a = environment.allocator;
            const io = environment.io;
            var reservation: ?account.Reservation = try book.reserve(self.needs);
            defer account.Reservation.release(&reservation);
            try parent.createDir(io, name, .default_dir);
            // Before Files exists this guard owns failed output. Afterwards its
            // final lease owns both removal and the reserved disk/mapping credits.
            var owned = false;
            errdefer if (!owned) parent.deleteTree(io, name) catch {};
            const files = try Files.create(environment, parent, name);
            owned = true;
            defer files.release() catch |err| std.log.err("search checkpoint cleanup: {s}", .{@errorName(err)});
            var directory = try parent.openDir(io, name, .{});
            defer directory.close(io);
            var lease: ?envs.Lease = try environment.retain();
            errdefer envs.Lease.release(&lease);
            const output = try a.create(OutputType);
            errdefer a.destroy(output);
            output.* = .{ .environment = lease, .input = try self.input.retain() };
            errdefer output.releaseContents();
            try output.parts.ensureTotalCapacity(a, self.native.items.len);
            try output.compactions.ensureTotalCapacity(a, self.native.items.len);
            if (self.restart) try output.exports.ensureTotalCapacity(a, self.native.items.len);
            var input_count: usize = 0;
            for (self.native.items) |item| input_count = try std.math.add(usize, input_count, item.captured.len);
            try output.relocations.ensureTotalCapacity(a, input_count);
            for (self.native.items, 0..) |item, i| {
                var filename: [32]u8 = undefined;
                const part_name = try std.fmt.bufPrint(&filename, "part-{d}", .{i});
                try directory.createDir(io, part_name, .default_dir);
                const owner = try files.child(part_name);
                defer owner.release() catch |err| std.log.err("checkpoint part cleanup: {s}", .{@errorName(err)});
                var target = Directory{ .gpa = a, .io = io, .dir = try directory.openDir(io, part_name, .{}), .paged_blocks = @import("encrypted_io.zig").EncryptedStorageIo.isEncryptedIo(io) };
                defer target.close();
                try target.ensureLayout();
                if (item.plan) |plan| {
                    var charge: ?account.Reservation = try reservation.?.split(.{ .disk = plan.usage().output_bytes_bound, .mapping = exportMapping(plan.usage()) });
                    defer account.Reservation.release(&charge);
                    try owner.charge(&charge);
                    var workspace: ?*Budget.Reservation = try Budget.Reservation.acquire(environment, try std.math.add(usize, plan.usage().export_heap_bound, item.key_heap));
                    defer Budget.Reservation.finish(&workspace);
                    const result = try export_values.exportValues(workspace.?.allocator(), plan, .{ .directory = &target });
                    var result_owned = false;
                    defer if (!result_owned) result.destroy();
                    output.parts.appendAssumeCapacity(try item.captured[0].exported(environment, owner, result.base(), workspace.?.allocator()));
                    if (self.restart) {
                        output.exports.appendAssumeCapacity(.{ .part = item.captured[0].id, .ordinal = i, .result = result });
                        result_owned = true;
                    }
                } else {
                    // Core obtains disk/mapping credit before each actual growth.
                    // The bounded allocator enforces heap credit before allocation.
                    // Failed output never replaces the captured readable image.
                    target.resources = try owner.admission(book);
                    const snapshots = try a.alloc(*const Snapshot, item.captured.len);
                    defer a.free(snapshots);
                    for (item.captured, snapshots) |part, *snapshot| snapshot.* = part.snapshot;
                    const combined = try Snapshot.compose(a, snapshots);
                    defer combined.release();
                    const result = try compact.compactSnapshot(a, combined, .{ .directory = &target });
                    var result_owned = false;
                    defer if (!result_owned) result.destroy();
                    try owner.compacted(result.usage().output_bytes);
                    var key_workspace: ?*Budget.Reservation = try Budget.Reservation.acquire(environment, item.key_heap);
                    defer Budget.Reservation.finish(&key_workspace);
                    const part = try item.captured[0].compacted(environment, owner, result.base(), key_workspace.?.allocator());
                    output.compactions.appendAssumeCapacity(result);
                    result_owned = true;
                    output.parts.appendAssumeCapacity(part);
                    for (item.captured) |old| output.relocations.appendAssumeCapacity(.{ .part = old.id, .target_part = part.id, .before_layouts = old.base.layouts(), .result = result });
                }
            }
            std.mem.sort(relocation.Relocation, output.relocations.items, {}, relocation.less);
            for (roles, 0..) |role, i| {
                const map_plan = self.maps[i] orelse {
                    continue;
                };
                var filename: [32]u8 = undefined;
                const map_name = try std.fmt.bufPrint(&filename, "map-{d}", .{@backingInt(role)});
                const file = try directory.createFile(io, map_name, .{ .read = true, .exclusive = true });
                defer file.close(io);
                const owner = try files.child(map_name);
                defer owner.release() catch |err| std.log.err("checkpoint map cleanup: {s}", .{@errorName(err)});
                var charge: ?account.Reservation = try reservation.?.split(.{ .disk = map_plan.plan.bytes, .mapping = map_plan.plan.bytes });
                defer account.Reservation.release(&charge);
                try owner.charge(&charge);
                var cleanup: ?maps.Cleanup = .{ .context = try owner.retain(), .run = releaseFiles };
                defer if (cleanup) |c| c.run(c.context);
                const binding = self.input.binding();
                const mapped = try maps.writeMappedInDir(a, map_plan.output(output.relocations.items), map_plan.plan, role, map_plan.write_tier, .{ .schema = binding.schema, .scope = binding.scope, .cut = binding.cut, .content = binding.content, .stats = binding.stats }, io, directory, map_name, file, buffer, &cleanup);
                defer mapped.release();
                // Return unused disk + mapping headroom between uncompressed plan
                // bound and exact LZ4-compressed on-disk map bytes immediately.
                try owner.shrinkMapped(mapped.descriptor.plan.bytes);
                // `mapped.cleanup` retains `owner` until `mapped` is released, so
                // `owner.directory` + `owner.name` remain valid for zero-copy hardlinking.
                mapped.file_source = .{ .directory = owner.directory, .path = owner.name };
                output.maps[i] = try Runs.prepend(a, self.input.map(role).backing(), map_plan.replacedRuns(), mapped);
                output.map_bytes += mapped.descriptor.plan.bytes;
            }
            return output;
        }
};

pub const Output = struct {
    const Self = @This();
    pub const Export = struct { part: [32]u8, ordinal: usize, result: *export_values.ExportResult };
    environment: ?envs.Lease,
    input: *Input,
    maps: [roles.len]?*Runs = @splat(null),
    map_bytes: u64 = 0,
    parts: std.ArrayList(*Part) = .empty,
    // Own each merge result once. Per-input relocation entries borrow it.
    compactions: std.ArrayList(*compact.CompactionResult) = .empty,
    /// Restart descriptors borrow these owners until manifest construction ends.
    exports: std.ArrayList(Export) = .empty,
    relocations: std.ArrayList(relocation.Relocation) = .empty,

    fn releaseContents(self: *Self) void {
        // Compaction backing borrows each part's file admission context.
        for (self.compactions.items) |result| result.destroy();
        self.compactions.deinit(self.environment.?.allocator());
        for (self.exports.items) |item| item.result.destroy();
        self.exports.deinit(self.environment.?.allocator());
        self.relocations.deinit(self.environment.?.allocator());
        for (self.parts.items) |part| part.release();
        self.parts.deinit(self.environment.?.allocator());
        for (self.maps) |map| if (map) |m| m.release();
        self.input.release();
    }
    pub fn destroy(self: *Self) void {
        self.releaseContents();
        const a = self.environment.?.allocator();
        var lease = self.environment;
        a.destroy(self);
        envs.Lease.release(&lease);
    }
    /// A CPU worker fixes E while preparing this replacement. The state owner
    /// adopts it only for that E; old readers retain their original generation.
    pub fn canRebase(self: *const Self, current: *const gen.Generation) !bool {
        const before = self.input.binding();
        const now = current.binding();
        if (before.scope != now.scope or !std.mem.eql(u8, &before.schema, &now.schema) or before.cut > now.cut) return error.WrongCheckpointCut;
        for (roles, 0..) |role, i| {
            if (self.maps[i] == null) continue;
            if (!mapOf(current, role).canRebaseFrom(self.input.map(role))) return false;
        }
        return true;
    }
    pub fn rebase(self: *const Self, current: *const gen.Generation) !*gen.Generation {
        const before = self.input.binding();
        const now = current.binding();
        if (before.scope != now.scope or !std.mem.eql(u8, &before.schema, &now.schema) or before.cut > now.cut) return error.WrongCheckpointCut;
        var builder = try gen.Builder.create(self.environment.?.environment, now.scope, @constCast(current.schema()), current);
        defer builder.deinit();
        try self.applyRoots(&builder);
        return builder.finishEquivalent(.{ .source = current });
    }
    fn applyRoots(self: *const Self, builder: *gen.Builder) !void {
            const a = self.environment.?.allocator();
            for (roles, 0..) |role, i| {
                const backing = self.maps[i] orelse continue;
                switch (role) {
                    .lexical_terms => {
                        var next = try builder.statistics.terms.rebase(a, self.input.map(role).terms, backing);
                        errdefer next.deinit();
                        builder.statistics.terms.deinit();
                        builder.statistics.terms = next;
                    },
                    else => {
                        var next = try builderMap(builder, role).*.rebase(self.input.map(role).map, backing);
                        errdefer next.deinit();
                        if (role == .addresses and self.relocations.items.len != 0) {
                            // Only C->E changes are resident after rebase. Freeze that small
                            // suffix while replacing its values; never copy the C base.
                            var held = try next.fork();
                            defer held.deinit();
                            var cursor = held.ramIterator("");
                            var batch: RunMap.Batch = .{};
                            defer batch.deinit(a);
                            while (try cursor.next()) |entry| {
                                var buffer: [native_image.encoded_address_bytes]u8 = undefined;
                                const value = try relocation.value(self.relocations.items, entry.value, &buffer);
                                if (value.ptr != entry.value.ptr) try batch.append(a, entry.key, value);
                            }
                            try batch.flushInto(&next, a);
                        }
                        const destination = builderMap(builder, role);
                        destination.deinit();
                        destination.* = next;
                    },
                }
            }
            for (self.parts.items) |output| {
                var next = try output.retain();
                defer next.release();
                var retired: std.ArrayList([32]u8) = .empty;
                defer retired.deinit(a);
                var had_relocations = false;
                for (self.relocations.items) |receipt| if (std.mem.eql(u8, &receipt.target_part, &output.id)) {
                    had_relocations = true;
                    const old = try self.input.native().getPart(receipt.part);
                    if ((&builder.native).getPart(receipt.part)) |present| {
                        const rebased = try present.rebased(old, next, receipt);
                        next.release();
                        next = rebased;
                        try retired.append(a, receipt.part);
                    } else |err| if (err == error.UnknownNativePart) {
                        // Concurrent writes deleted every doc in `receipt.part` and `pruneDeadParts`
                        // removed it before rebase (`ZS-447`).
                        const rebased = try Part.rebaseAllDeleted(old, next, receipt);
                        next.release();
                        next = rebased;
                    } else return err;
                };
                if (!had_relocations) {
                    const old = try self.input.native().getPart(output.id);
                    const present = try (&builder.native).getPart(output.id);
                    const rebased = try present.rebased(old, next, null);
                    next.release();
                    next = rebased;
                    try builder.native.setPart(a, next);
                } else if (retired.items.len != 0) {
                    try builder.native.replaceParts(a, retired.items, next);
                } else {
                    try builder.native.setPart(a, next);
                }
            }
            try builder.native.pruneDeadParts(a);
        }
};
/// Fixed input roots and row order are borrowed from the enclosing Plan.
/// Predicates run once while preparing; output consumes only the selection.
const PreparedMap = struct {
    const Self = @This();
    view: MapView,
    plan: maps.Plan,
    selection: std.ArrayList(u8) = .empty,
    raw_rows: usize,
    dead_sources: u64 = 0,
    write_tier: maps.WriteTier = .compacted,
        /// Choose adjacent runs from their immutable byte summaries. The sum
        /// bounds the normalized result, so the first unselected class remains
        /// strictly larger even when duplicate keys or dead rows disappear.
        /// Only RAM and the final selected merge are walked; no growing prefix
        /// is re-read just to decide whether another run belongs to this job.
        fn delta(a: std.mem.Allocator, original: MapView) !Self {
            var view = original;
            const prior = if (view.image.map(view.role).backing()) |runs| runs.maps else &.{};
            view.prefix = if (prior.len == 0) null else 0;
            var ram = try create(a, view);
            const large_run_bytes: u64 = 4 << 20;
            const large_fanin: usize = 8;
            const max_runs_before_merge: usize = 16;
            const hard_merge_runs: usize = Runs.capacity - 2;
            var count: usize = 0;
            var bound = ram.plan.bytes;
            if (prior.len >= hard_merge_runs) {
                count = prior.len;
            } else if (prior.len >= max_runs_before_merge) {
                // Incremental tier-bounded merge: coalesce at least the newest
                // `large_fanin` runs up to the first major size-tier jump so we
                // stay below `max_runs_before_merge` without rewriting a huge base.
                while (count < prior.len) {
                    const prev_bytes = prior[count].descriptor.plan.bytes;
                    if (count >= large_fanin and prev_bytes > bound *| 4) break;
                    bound +|= prev_bytes;
                    count += 1;
                }
            } else {
                // Size-tiered compaction: coalesce tiny NRT deltas (< 4 MiB)
                // immediately (fan-in 2), while large bulk-ingest runs (>= 4 MiB)
                // wait for fan-in 8 so working spills write only the RAM delta
                // instead of cascading O(N log N) re-merges.
                while (count < prior.len) {
                    const prev_bytes = prior[count].descriptor.plan.bytes;
                    if (std.math.log2_int(u64, prev_bytes) > std.math.log2_int(u64, bound)) break;
                    if (prev_bytes >= large_run_bytes) {
                        var j = count;
                        var tier_bound = bound;
                        while (j < prior.len and prior[j].descriptor.plan.bytes >= large_run_bytes and std.math.log2_int(u64, prior[j].descriptor.plan.bytes) <= std.math.log2_int(u64, tier_bound)) : (j += 1) {
                            tier_bound +|= prior[j].descriptor.plan.bytes;
                        }
                        if ((j - count) + 1 < large_fanin) break;
                        count = j;
                        bound = tier_bound;
                        continue;
                    }
                    bound +|= prev_bytes;
                    count += 1;
                }
            }
            // Force full merge on `.entities` when deleted tombstones/overwrites exceed 50%
            // of total records (or when all documents were deleted) so deleted anchors never
            // accumulate indefinitely behind large base runs (`ZS-355`).
            if (view.role == .entities and prior.len > 0 and count < prior.len) {
                var total_records: u64 = ram.plan.records;
                for (prior) |m| total_records +|= m.descriptor.plan.records;
                if ((view.image.live_documents == 0 and total_records > 0) or
                    total_records > view.image.live_documents *| 2 +| 256)
                {
                    count = prior.len;
                }
            }
            if (count == 0) {
                // Runs entering the persistent fan-in-8 base tier directly
                // (`>= large_run_bytes`) are long-lived and use `.compacted`
                // encoding; smaller ephemeral deltas stay on fast `.l0_flush`.
                ram.write_tier = if (ram.plan.bytes >= large_run_bytes) .compacted else .l0_flush;
                return ram;
            }
            ram.deinit(a);
            view.prefix = if (count == prior.len) null else count;
            var merged = try create(a, view);
            merged.write_tier = .compacted;
            return merged;
        }
        fn replacedRuns(self: *const Self) usize {
            return self.view.prefix orelse if (self.view.image.map(self.view.role).backing()) |runs| runs.maps.len else 0;
        }
        fn create(a: std.mem.Allocator, view: MapView) !Self {
            var selected: std.ArrayList(u8) = .empty;
            errdefer selected.deinit(a);
            var size: maps.Plan.Sizer = .{};
            var rows: usize = 0;
            var dead_sources: u64 = 0;
            var source = view.iterator();
            defer source.deinit();
            var edges = view.image.edgeFilter(view.role == .reverse);
            while (try source.next()) |entry| {
                if (view.prefix == null and rows % 8 == 0) try selected.append(a, 0);
                if (view.role == .sources and view.prefix == null and (entry.value.len == 0 or entry.value[0] == 0)) {
                    dead_sources += 1;
                }
                if (try view.keep(&edges, entry)) {
                    if (view.prefix == null) selected.items[rows / 8] |= @as(u8, 1) << @intCast(rows % 8);
                    try size.add(entry);
                }
                rows = try std.math.add(usize, rows, 1);
            }
            return .{ .view = view, .plan = try size.finish(), .selection = selected, .raw_rows = rows, .dead_sources = dead_sources };
        }
        fn deinit(self: *Self, a: std.mem.Allocator) void {
            self.selection.deinit(a);
        }
        fn output(self: *const Self, relocations: []const relocation.Relocation) OutputView {
            return .{ .prepared = self, .relocations = relocations };
        }
        const OutputView = struct {
            prepared: *const Self,
            relocations: []const relocation.Relocation,
            pub fn iterator(self: OutputView, from: []const u8) Cursor {
                std.debug.assert(from.len == 0);
                return .{ .view = self, .source = self.prepared.view.iterator() };
            }
        };
        const Cursor = struct {
            view: OutputView,
            source: RoleStore.Iterator,
            ordinal: usize = 0,
            buffer: [native_image.encoded_address_bytes]u8 = undefined,
            pub fn deinit(self: *Cursor) void {
                self.source.deinit();
            }
            pub fn next(self: *Cursor) !?maps.Entry {
                const p = self.view.prepared;
                while (try self.source.next()) |entry| {
                    if (self.ordinal >= p.raw_rows) return error.ChangedMapInput;
                    const keep = if (p.view.prefix != null) true else p.selection.items[self.ordinal / 8] & (@as(u8, 1) << @intCast(self.ordinal % 8)) != 0;
                    self.ordinal += 1;
                    if (!keep) continue;
                    if (p.view.role == .addresses) return .{ .key = entry.key, .value = try relocation.value(self.view.relocations, entry.value, &self.buffer) };
                    return entry;
                }
                if (self.ordinal != p.raw_rows) return error.ChangedMapInput;
                return null;
            }
        };
};

const MapView = struct {
    const Self = @This();
    image: *const Input,
    role: maps.Role,
    prefix: ?usize = null,
    drop_retired_sources: bool = false,
    fn iterator(self: Self) RoleStore.Iterator {
        const store = self.image.map(self.role);
        return if (self.prefix) |count| store.prefixIterator("", count) else store.iterator("");
    }
    fn keep(self: Self, edges: *@import("../read/relations.zig").Relations.EdgeFilter, entry: maps.Entry) !bool {
        if (self.prefix != null) return true;
        return switch (self.role) {
            .entities => entry.value.len != 0 and entry.value[0] != 0,
            .sources => if (self.drop_retired_sources) (entry.value.len != 0 and entry.value[0] != 0) else true,
            .forward => entry.value.len != 0,
            .reverse => try edges.keep(entry.key, entry.value),
            .lexical_terms => blk: {
                const pair = try term_stats.decodeDelta(entry.value);
                break :blk pair.documents != 0 or pair.frequency != 0;
            },
            .lexical_fields, .sparse_documents, .sparse_dimensions => !std.mem.allEqual(u8, entry.value, 0),
            .addresses => entry.value.len != 0,
        };
    }
};

fn releaseFiles(pointer: *anyopaque) void {
    const files: *Files = @ptrCast(@alignCast(pointer));
    files.release() catch |err| std.log.err("search map cleanup: {s}", .{@errorName(err)});
}
