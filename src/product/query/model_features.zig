//! Same-snapshot feature materialization. Returned values belong to the collect
//! scratch arena and are encoded before the root pin or native result is released.
const std = @import("std");
const A = std.mem.Allocator;
const raw = @import("../../protocol/search/model.zig");
const values = @import("../../protocol/search/values.zig");
const spatial_source = @import("wimble_kernel").spatial.source;
const IndexReader = @import("wimble_kernel").index.read.reader.IndexReader;
const search = @import("wimble_kernel").query.model;
const formats = @import("wimble_kernel").storage.formats;
const Schema = @import("../source/schema.zig").Schema;
const BodyRef = @import("../shard/body_store.zig").BodyRef;
const shard_codec = @import("../cluster/shard_codec.zig");

/// Thread-safe callback reading one snapshot-pinned `BodyRef` (`BREBDY01`) from
/// the owning shard's `BodyStore` without exposing mutable `ShardEngine` state.
pub const BodyReader = struct {
    ctx: *anyopaque,
    read_fn: *const fn (ctx: *anyopaque, a: A, ref: BodyRef) anyerror![]u8,
};

const Work = struct {
    pub fn charge(_: @This(), n: usize) !void {
        try @import("wimble_kernel").runtime.execution.charge(n);
    }
};
const Field = struct { id: u16, feature: raw.Feature, spatial: ?spatial_source.Plan = null };
const Binding = union(enum) { value: usize, missing: raw.Value, field: Field };
pub const Prepared = struct {
    bindings: []const Binding,
    plan: values.Plan,
    pub fn init(a: A, schema: *const Schema, plan: values.Plan, features: []const raw.Feature) !Prepared {
        if (features.len == 0) return .{ .bindings = &.{}, .plan = plan };
        const bindings = try a.alloc(Binding, features.len);
        var projection: std.ArrayList(values.Binding) = .empty;
        try projection.appendSlice(a, plan.projection);
        for (features, bindings) |feature, *binding| {
            try @import("wimble_kernel").runtime.execution.charge(1);
            if (feature == .value) {
                binding.* = .{ .value = projection.items.len };
                try projection.append(a, feature.value);
                continue;
            }
            const name = switch (feature) {
                .value => unreachable,
                .projected_text => |f| f.name,
                inline else => |f| f,
            };
            const id = schema.native.borrow().fieldByName(name);
            if (id == null or id.? >= schema.user_fields) {
                binding.* = .{ .missing = if (feature == .vector) .{ .vector = null } else .{ .text = &.{} } };
                continue;
            }
            const def = schema.native.borrow().field(id.?);
            var field = Field{ .id = id.?, .feature = feature };
            switch (feature) {
                .value => unreachable,
                .vector => if (def.type != .vector) return error.FieldTypeMismatch,
                .stored => {},
                .current_text => if (!((def.type == .text or def.type == .string) and def.fast) and def.type != .binary) return error.FieldTypeMismatch,
                .projected_text => |p| if (p.json != null) {
                    if (def.type != .json) return error.FieldTypeMismatch;
                } else {
                    field.spatial = try spatial_source.Plan.prepare(schema.native.borrow(), id.?, switch (p.spatial.?) {
                        .axis => |n| .{ .axis = n },
                        .distance => |x| .{ .distance = .{ .lat = x.lat, .lon = x.lon } },
                        .ip => .ip,
                        .tuple => .tuple,
                        .geotile => |n| .{ .geotile = n },
                    });
                    if (field.spatial.?.kind() != .string) return error.FieldTypeMismatch;
                },
            }
            binding.* = .{ .field = field };
        }
        var result = plan;
        result.projection = projection.items;
        return .{ .bindings = bindings, .plan = result };
    }
    pub fn row(
        self: Prepared,
        a: A,
        scratch_base: A,
        reader: *const IndexReader,
        generation: *const @import("../read/generation.zig").Generation,
        body_reader: ?BodyReader,
        entity_key: @import("../source/identity.zig").EntityKey,
        hit: search.Hit,
        projection: []const ?@import("wimble_kernel").query.frame.api.model.Scalar,
    ) ![]const raw.Value {
        const result = try a.alloc(raw.Value, self.bindings.len);
        var stored: ?[]formats.StoredField = null;
        var hit_scratch = std.heap.ArenaAllocator.init(scratch_base);
        defer hit_scratch.deinit();
        var hit_cache: CanonicalHitCache = .{};
        for (self.bindings, result) |binding, *out| {
            try @import("wimble_kernel").runtime.execution.charge(1);
            out.* = switch (binding) {
                .missing => |v| v,
                .value => |index| .{ .scalar = if (projection[index]) |v| @import("value_plan.zig").external(v) else null },
                .field => |f| blk: {
                    if (f.feature == .vector) {
                        var owned = try reader.vectorValuesOwned(a, .{ .segment_ord = hit.segment_ord, .doc_id = hit.doc_id }, f.id);
                        defer owned.deinit();
                        const input: ?@import("../../protocol/search/vector.zig").Input = if (owned.value) |v| switch (v) {
                            .dense => |x| .{ .dense = x },
                            .sparse => |x| .{ .sparse = .{ .indices = x.indices, .values = x.values } },
                            .multi_dense => |x| .{ .multi_dense = .{ .values = x.values, .rows = std.math.cast(u32, x.rows) orelse return error.QueryTooComplex } },
                        } else null;
                        if (input) |v| try @import("wimble_kernel").runtime.execution.charge(switch (v) {
                            .dense => |x| x.len,
                            .sparse => |x| x.values.len + x.indices.len,
                            .multi_dense => |x| x.values.len,
                        });
                        break :blk .{ .vector = try values.copy(@TypeOf(input), a, input) };
                    }
                    var texts: std.ArrayList([]const u8) = .empty;
                    switch (f.feature) {
                        .stored => |field_name| {
                            const schema = generation.schema();
                            if (!schema.isUserStored(f.id)) {
                                // Respect explicit caller `stored = false` (`ZS-301`).
                            } else if (schema.native.borrow().field(f.id).stored) {
                                if (stored == null) stored = try reader.storedFieldsEncoded(a, hit);
                                for (stored.?) |field| if (field.field_id == f.id) {
                                    try texts.append(a, field.value);
                                };
                            } else {
                                // Single-SSOT deduplicated field (`ZS-301`): materialize
                                // directly from the snapshot-exact canonical `BodyRef` (`BREBDY01`),
                                // keeping transient unrequested fields in per-hit `hit_scratch`.
                                try appendCanonicalStoredText(a, hit_scratch.allocator(), generation, body_reader, entity_key, field_name, &hit_cache, &texts);
                            }
                        },
                        .current_text => {
                            for (try reader.currentFields(a, hit, f.id)) |field| try texts.append(a, switch (field.value) {
                                .string, .binary => |x| x,
                                else => return error.FieldTypeMismatch,
                            });
                        },
                        .projected_text => |p| if (p.json) |j| {
                            var owned = try reader.jsonValues(a, .{ .segment_ord = hit.segment_ord, .doc_id = hit.doc_id }, f.id, j.path, .{ .max_bytes = std.math.maxInt(usize), .max_values = std.math.maxInt(usize) });
                            defer owned.deinit();
                            for (owned.items) |item| if (item == .string) {
                                try texts.append(a, try a.dupe(u8, item.string));
                            };
                        } else {
                            var it = try f.spatial.?.iterator(a, &reader.segments[hit.segment_ord], hit.doc_id, f.id, Work{});
                            while (try it.next(Work{})) |value| try texts.append(a, value.text);
                        },
                        else => unreachable,
                    }
                    for (texts.items) |text| try @import("wimble_kernel").runtime.execution.charge(1 + text.len);
                    break :blk .{ .text = texts.items };
                },
            };
        }
        return result;
    }
};

const CanonicalHitCache = struct {
    const Entities = @import("../read/entities.zig").Entities;
    entity_loaded: bool = false,
    entity: ?Entities.Entity = null,
    body_loaded: bool = false,
    decoded_fields: []const @import("../source/effect.zig").FieldRow = &.{},
};

fn appendCanonicalStoredText(
    a: A,
    ha: A,
    generation: *const @import("../read/generation.zig").Generation,
    body_reader: ?BodyReader,
    entity_key: @import("../source/identity.zig").EntityKey,
    field_name: []const u8,
    cache: *CanonicalHitCache,
    texts: *std.ArrayList([]const u8),
) !void {
    if (!cache.entity_loaded) {
        cache.entity = try generation.entities().entity(ha, entity_key);
        cache.entity_loaded = true;
    }
    const entity = cache.entity orelse return;
    if (!entity.anchor.metadata.present) return;
    const ref = entity.anchor.bodyRef();
    if (ref.isEmpty()) return;
    const br = body_reader orelse return error.MissingNativeMapping;
    if (!cache.body_loaded) {
        const raw_bytes = try br.read_fn(br.ctx, ha, ref);
        try @import("wimble_kernel").runtime.execution.charge(1 + raw_bytes.len);
        const decoded = try shard_codec.decodeCanonicalEntityInto(ha, raw_bytes);
        cache.decoded_fields = decoded.fields;
        cache.body_loaded = true;
    }
    for (cache.decoded_fields) |row_field| {
        if (std.mem.eql(u8, row_field.name, field_name)) {
            for (row_field.values) |v| try texts.append(a, try a.dupe(u8, v));
        }
    }
}
