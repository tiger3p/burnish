//! One native IO lane owns one mutable single-pass `TrackedWriter`.
//! Documents stream directly into Core with zero intermediate `NativePlan` or
//! `planPreparedCohort` passes, emitting pre-sorted `SegmentStats` on seal.
const std = @import("std");
const envs = @import("../../runtime/environment.zig");
const Schema = @import("../source/schema.zig").Schema;
const ids = @import("../source/identity.zig");
const model = @import("wimble_kernel").model.document;
const tracked = @import("wimble_kernel").index.write.tracked;
const Unit = @import("unit.zig").Unit;
const Part = @import("part.zig").Part;
const Account = @import("account.zig").Account;
const Reservation = @import("account.zig").Reservation;

inline fn nowNs(env: *const envs.Environment) i96 {
    return if (env.diagnostic_time) std.Io.Clock.awake.now(env.io).nanoseconds else 0;
}

inline fn elapsedNs(start: i96, end: i96) u64 {
    return if (end > start) @intCast(end - start) else 0;
}

pub const Measurement = struct { planning_ns: u64 = 0, append_seal_ns: u64 = 0, part_ns: u64 = 0 };
pub const Limits = struct { heap: usize, disk: u64, mapping: u64 };

pub const DocumentInput = struct {
    key: ids.EntityKey,
    doc: model.Document,
    input_bytes: usize,
    version: u64 = 0,
};

pub const Output = struct {
    part: *Part,
    seal: *tracked.SealedRun,
    measurement: Measurement,
    pub fn deinit(self: *Output) void {
        self.seal.release();
        self.part.release();
    }
};

pub const Lane = struct {
    pub const Step = enum { idle, planning, append_seal, part, complete };
    step: Step = .idle,
    environment: ?envs.Lease,
    directory: std.Io.Dir,
    scope: u64,
    boot: [16]u8,
    schema: *Schema,
    limits: Limits,
    account: *Account,
    unit: ?*Unit = null,
    defer_vector_graph_below_docs: u32 = 0,
    /// When enabled by `ShardIndexer`, small ephemeral online delta batches
    /// (`<= 31` docs and `< 16 KiB` raw bytes) use a pure-Zig Core `RamStore`
    /// unit to avoid filesystem `openat(O_CREAT)` stalls behind concurrent `F_FULLFSYNC`s.
    enable_memory_delta: bool = false,
    mem_unit: ?*Unit = null,
    rotation: u64 = 0,

    /// Cap each ephemeral in-memory delta unit at 4 MiB so rotated units free
    /// promptly after checkpoint compaction while absorbing bursts of 1-doc online edits.
    const mem_unit_rotate_bytes: usize = 4 * 1024 * 1024;
    const mem_batch_max_docs: usize = 31;
    const mem_batch_max_bytes: usize = 16 * 1024;

    pub fn create(environment: *envs.Environment, directory: std.Io.Dir, scope: u64, boot: [16]u8, schema: *Schema, limits: Limits, account: *Account) !*Lane {
        if (limits.heap == 0 or limits.disk == 0 or limits.mapping == 0) return error.InvalidNativeLane;
        var lease: ?envs.Lease = try environment.retain();
        errdefer envs.Lease.release(&lease);
        const s = try schema.retain();
        errdefer s.release();
        _ = try @import("../../runtime/budget.zig").Budget.usage(environment);
        const book = try account.retain();
        errdefer book.release();
        const a = lease.?.allocator();
        const self = try a.create(Lane);
        self.* = .{ .environment = lease, .directory = directory, .scope = scope, .boot = boot, .schema = s, .limits = limits, .account = book };
        return self;
    }

    pub fn rotate(self: *Lane) !void {
        if (self.unit) |unit| {
            self.unit = null;
            try unit.destroy();
        }
        const nonce = try self.nextNonce();
        self.unit = try Unit.create(self.environment.?.environment, self.directory, self.scope, nonce, self.schema, self.limits.heap, self.account);
    }

    fn rotateMem(self: *Lane) !void {
        if (self.mem_unit) |unit| {
            self.mem_unit = null;
            try unit.destroy();
        }
        const nonce = try self.nextNonce();
        self.mem_unit = try Unit.createInMemory(self.environment.?.environment, self.scope, nonce, self.schema, self.limits.heap);
    }

    fn nextNonce(self: *Lane) ![16]u8 {
        self.rotation = try std.math.add(u64, self.rotation, 1);
        var hash = std.crypto.hash.sha2.Sha256.init(.{});
        hash.update(&self.boot);
        hash.update(&std.mem.toBytes(self.rotation));
        return hash.finalResult()[0..16].*;
    }

    /// Release any live `Unit` after a checkpoint so old `native-*` working
    /// directories and in-memory delta units are freed immediately.
    pub fn releaseUnit(self: *Lane) void {
        if (self.unit) |unit| {
            self.unit = null;
            unit.destroy() catch {};
        }
        if (self.mem_unit) |unit| {
            self.mem_unit = null;
            unit.destroy() catch {};
        }
    }

    pub fn detachRun(self: *Lane) ?*Unit {
        if (self.mem_unit) |unit| {
            self.mem_unit = null;
            unit.destroy() catch {};
        }
        const old = self.unit;
        self.unit = null;
        return old;
    }

    pub fn exchangeSchema(self: *Lane, owned: **Schema) ?*Unit {
        std.debug.assert(std.mem.eql(u8, self.schema.kind, owned.*.kind));
        std.mem.swap(*Schema, &self.schema, owned);
        return self.detachRun();
    }

    /// Single-pass execution: streams `inputs` directly into `TrackedWriter`
    /// and seals one immutable `Part` + pre-sorted `SegmentStats`.
    pub fn executeDocuments(self: *Lane, inputs: []const DocumentInput) !Output {
        self.step = .planning;
        const env = self.environment.?.environment;
        const a = env.allocator;
        const started = nowNs(env);
        if (inputs.len == 0) return error.EmptyNativeCohort;

        var raw_bytes: usize = 0;
        var key_bytes: usize = 0;
        for (inputs) |in| {
            raw_bytes +|= in.input_bytes;
            key_bytes +|= in.key.key.len;
        }
        const binding = @import("key_order.zig").Binding{ .field = self.schema.key_field, .namespace = self.schema.kind };
        const key_heap = try std.math.add(
            usize,
            try @import("key_order.zig").Order.nativeKeysHeapBound(binding.field, inputs.len, key_bytes, binding.namespace.len),
            Part.freshOwnerHeapBytes(),
        );

        const min_costs = tracked.TrackedWriter.minimumDocumentCost(self.schema.native.borrow());
        // Conservative heap/disk estimate for admission without running any
        // intermediate planning pass. `files.prepay` returns unused credit on finish.
        const est_heap: usize = @max(min_costs.heap_peak, raw_bytes *| 3 +| (256 << 10)) +| key_heap;
        const est_disk: u64 = @max(min_costs.output_bytes_bound, @as(u64, raw_bytes) *| 2 +| (128 << 10));
        const est_mapping: u64 = est_disk;

        const Budget = @import("../../runtime/budget.zig").Budget;
        const usage_now = try Budget.usage(env);
        const Workspace = Budget.Workspace;
        const reserved = Workspace.active(env);
        const single_item = inputs.len == 1;
        const ceiling = if (reserved) usage_now.limit else usage_now.ordinary_limit;
        const effective_used = usage_now.used -| Workspace.remaining(env);

        if (!single_item) {
            if (est_heap > self.limits.heap or effective_used +| est_heap > ceiling or est_disk > self.limits.disk or est_mapping > self.limits.mapping) {
                return error.NativeCohortTooLarge;
            }
        }
        if (est_disk > self.account.capacity.disk and !single_item) return error.NativeCohortTooLarge;

        const use_mem_unit = self.enable_memory_delta and inputs.len <= mem_batch_max_docs and raw_bytes < mem_batch_max_bytes;
        const active_slot: *?*Unit = if (use_mem_unit) &self.mem_unit else &self.unit;
        if (use_mem_unit) {
            if (self.mem_unit) |mu| {
                if (mu.files.ramStore()) |rs| {
                    if (rs.totalBytes() >= mem_unit_rotate_bytes) try self.rotateMem();
                }
            } else {
                try self.rotateMem();
            }
        } else if (self.unit == null) {
            try self.rotate();
        }

        const workspace_req = @min(est_heap, self.limits.heap);
        try Workspace.ensureCurrent(env, workspace_req);
        defer Workspace.releaseFloor(env);

        var stage: ?Reservation = null;
        defer Reservation.release(&stage);
        if (!use_mem_unit) {
            const reserve_disk = @min(est_disk, self.account.capacity.disk);
            const reserve_map = @min(est_mapping, self.account.capacity.disk);
            const needs = @import("account.zig").Needs{ .disk = reserve_disk, .mapping = reserve_map };
            stage = self.account.reserve(needs) catch |err| {
                if (err == error.NativeCapacity) return error.NativeFilePressure;
                return err;
            };
            try active_slot.*.?.files.prepay(&stage);
        }
        defer if (!use_mem_unit) if (active_slot.*) |unit| unit.files.finishPrepaid();

        errdefer {
            std.log.warn("NativeLane executeDocuments failed scope={d} step={s} docs={d} raw_bytes={d}", .{
                self.scope, @tagName(self.step), inputs.len, raw_bytes,
            });
            // Detach broken Unit instead of permanently bricking the shard so
            // subsequent writes cleanly rotate into a fresh Unit!
            if (active_slot.*) |unit| {
                if (!use_mem_unit) unit.files.finishPrepaid();
                active_slot.* = null;
                unit.destroy() catch {};
            }
        }
        self.step = .append_seal;
        active_slot.*.?.writer.setDeferVectorGraphBelowDocs(self.defer_vector_graph_below_docs);
        const executing = nowNs(env);
        for (inputs) |in| {
            _ = try active_slot.*.?.writer.appendValidatedDocument(in.doc);
        }
        const seal = try active_slot.*.?.writer.seal(a);
        errdefer seal.release();

        const preparing_part = nowNs(env);
        self.step = .part;
        const part = try Part.create(env, active_slot.*.?.files, seal.base(), binding);
        const finished = nowNs(env);
        self.step = .complete;
        return .{
            .part = part,
            .seal = seal,
            .measurement = .{
                .planning_ns = elapsedNs(started, executing),
                .append_seal_ns = elapsedNs(executing, preparing_part),
                .part_ns = elapsedNs(preparing_part, finished),
            },
        };
    }

    pub fn destroy(self: *Lane) !void {
        const a = self.environment.?.allocator();
        const closed = if (self.unit) |unit| unit.destroy() else {};
        const mem_closed = if (self.mem_unit) |unit| unit.destroy() else {};
        self.schema.release();
        self.account.release();
        var lease = self.environment;
        a.destroy(self);
        envs.Lease.release(&lease);
        try closed;
        try mem_closed;
    }

    /// Teardown variant for `deinit()` paths where panicking on filesystem
    /// cleanup errors is invalid: `Files.release()` already quarantines any
    /// unfreed disk reservation and increments `account.namespace_failures`.
    pub fn deinit(self: *Lane) void {
        self.destroy() catch |err| {
            std.log.warn("NativeLane deinit cleanup failed scope={d} err={s}", .{ self.scope, @errorName(err) });
        };
    }
};
