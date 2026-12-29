//! Canonical online schema evolution definition (`BRSCHEMA`) and entity
//! transformation rules for Multi-Raft `begin_schema` / `get_schema` / `cancel_schema`.
const std = @import("std");
const A = std.mem.Allocator;
const envs = @import("../../runtime/environment.zig");
const codec = @import("../codec.zig");
const Schema = @import("../source/schema.zig").Schema;
const Reference = @import("../source/schema.zig").Reference;
const effect = @import("../source/effect.zig");
const model = @import("wimble_kernel").model.schema;
const manifest = @import("wimble_kernel").index.catalog.manifest;
const Provider = @import("wimble_kernel").analysis.analyzer.Provider;

pub const Missing = union(enum) { absent, fail, value: []const []const u8 };
pub const Field = struct { target: []const u8, source: ?[]const u8, missing: Missing };
pub const Relation = struct { target: []const u8, source: ?[]const u8 };
pub const Rules = struct {
    fields: []const Field,
    drop_fields: []const []const u8 = &.{},
    relations: []const Relation = &.{},
    drop_relations: []const []const u8 = &.{},
};

pub const JsonFieldRule = struct {
    target: []const u8,
    source: ?[]const u8 = null,
    /// `"absent"` (default), `"fail"`, `{"value": [...]}`, or legacy `"value"` with `default_values`.
    missing: ?std.json.Value = null,
    default_values: ?[]const []const u8 = null,
};

pub const JsonRelationRule = struct {
    target: []const u8,
    source: ?[]const u8 = null,
};

pub const JsonRulesSpec = struct {
    fields: ?[]const JsonFieldRule = null,
    drop_fields: ?[]const []const u8 = null,
    relations: ?[]const JsonRelationRule = null,
    drop_relations: ?[]const []const u8 = null,
};

fn parseJsonMissing(aa: A, target_def: model.FieldDef, fr: JsonFieldRule) !Missing {
    const val = fr.missing orelse {
        if (fr.default_values != null) return error.InvalidSchemaTransform;
        return .absent;
    };
    switch (val) {
        .null => {
            if (fr.default_values != null) return error.InvalidSchemaTransform;
            return .absent;
        },
        .string => |s| {
            if (std.mem.eql(u8, s, "absent")) {
                if (fr.default_values != null) return error.InvalidSchemaTransform;
                return .absent;
            }
            if (std.mem.eql(u8, s, "fail")) {
                if (fr.default_values != null) return error.InvalidSchemaTransform;
                return .fail;
            }
            if (std.mem.eql(u8, s, "value")) {
                const dv = fr.default_values orelse return error.InvalidSchemaTransform;
                return .{ .value = dv };
            }
            return error.InvalidSchemaTransform;
        },
        .object => |o| {
            if (fr.default_values != null) return error.InvalidSchemaTransform;
            if (o.count() != 1) return error.InvalidSchemaTransform;
            const v = o.get("value") orelse return error.InvalidSchemaTransform;
            if (v != .array) return error.InvalidSchemaTransform;
            const arr = try aa.alloc([]const u8, v.array.items.len);
            for (v.array.items, arr) |item, *dst| {
                if (target_def.type == .json) {
                    dst.* = try std.json.Stringify.valueAlloc(aa, item, .{});
                    continue;
                }
                if (target_def.type == .binary) {
                    if (item != .string) return error.InvalidSchemaTransform;
                    const decoder = std.base64.standard.Decoder;
                    const out_len = decoder.calcSizeForSlice(item.string) catch return error.InvalidSchemaTransform;
                    const out_bytes = try aa.alloc(u8, out_len);
                    decoder.decode(out_bytes, item.string) catch return error.InvalidSchemaTransform;
                    dst.* = out_bytes;
                    continue;
                }
                dst.* = switch (item) {
                    .string => |s| s,
                    .integer => |i| try std.fmt.allocPrint(aa, "{d}", .{i}),
                    .float => |f| try std.fmt.allocPrint(aa, "{d}", .{f}),
                    .number_string => |ns| ns,
                    .bool => |b| if (b) "true" else "false",
                    .array, .object => try std.json.Stringify.valueAlloc(aa, item, .{}),
                    .null => return error.InvalidSchemaTransform,
                };
            }
            return .{ .value = arr };
        },
        else => return error.InvalidSchemaTransform,
    }
}

/// Canonical single-SSOT JSON schema-evolution rules compiler shared by
/// `cli/admin_render.zig` and `cluster/cluster_collections.zig`.
/// Independently auto-synthesizes any omitted (`null`) subsection and sorts
/// all four rule slices lexicographically as required by `Definition.create`.
pub fn compileJsonRules(
    aa: A,
    old: *const Schema,
    next: *const Schema,
    raw_rules: ?JsonRulesSpec,
) !Rules {
    const old_native = old.native.borrow();
    const next_native = next.native.borrow();

    var field_rules: std.ArrayList(Field) = .empty;
    var drop_fields: std.ArrayList([]const u8) = .empty;
    var rel_rules: std.ArrayList(Relation) = .empty;
    var drop_rels: std.ArrayList([]const u8) = .empty;

    if (raw_rules != null and raw_rules.?.fields != null) {
        for (raw_rules.?.fields.?) |fr| {
            const fid = next_native.fieldByName(fr.target) orelse return error.InvalidSchemaTransform;
            if (fid >= next.user_fields) return error.InvalidSchemaTransform;
            const target_def = next_native.field(fid);
            const missing = try parseJsonMissing(aa, target_def, fr);
            try field_rules.append(aa, .{ .target = fr.target, .source = fr.source, .missing = missing });
        }
    } else {
        for (0..next.user_fields) |i| {
            const nf = next_native.field(@intCast(i));
            const in_old = if (old_native.fieldByName(nf.name)) |oid| oid < old.user_fields else false;
            try field_rules.append(aa, .{
                .target = nf.name,
                .source = if (in_old) nf.name else null,
                .missing = .absent,
            });
        }
    }

    if (raw_rules != null and raw_rules.?.drop_fields != null) {
        for (raw_rules.?.drop_fields.?) |df| try drop_fields.append(aa, try aa.dupe(u8, df));
    } else if (raw_rules == null or raw_rules.?.fields == null) {
        for (0..old.user_fields) |i| {
            const of = old_native.field(@intCast(i));
            const in_next = if (next_native.fieldByName(of.name)) |nid| nid < next.user_fields else false;
            if (!in_next) try drop_fields.append(aa, of.name);
        }
    }

    if (raw_rules != null and raw_rules.?.relations != null) {
        for (raw_rules.?.relations.?) |rr| {
            try rel_rules.append(aa, .{ .target = rr.target, .source = rr.source });
        }
    } else {
        for (next.relations) |nr| {
            var in_old = false;
            for (old.relations) |or_ref| if (std.mem.eql(u8, or_ref.name, nr.name)) {
                in_old = true;
                break;
            };
            try rel_rules.append(aa, .{ .target = nr.name, .source = if (in_old) nr.name else null });
        }
    }

    if (raw_rules != null and raw_rules.?.drop_relations != null) {
        for (raw_rules.?.drop_relations.?) |dr| try drop_rels.append(aa, try aa.dupe(u8, dr));
    } else if (raw_rules == null or raw_rules.?.relations == null) {
        for (old.relations) |or_ref| {
            var in_next = false;
            for (next.relations) |nr| if (std.mem.eql(u8, nr.name, or_ref.name)) {
                in_next = true;
                break;
            };
            if (!in_next) try drop_rels.append(aa, or_ref.name);
        }
    }

    std.mem.sortUnstable(Field, field_rules.items, {}, struct {
        fn less(_: void, l: Field, r: Field) bool {
            return std.mem.order(u8, l.target, r.target) == .lt;
        }
    }.less);
    std.mem.sortUnstable([]const u8, drop_fields.items, {}, struct {
        fn less(_: void, l: []const u8, r: []const u8) bool {
            return std.mem.order(u8, l, r) == .lt;
        }
    }.less);
    std.mem.sortUnstable(Relation, rel_rules.items, {}, struct {
        fn less(_: void, l: Relation, r: Relation) bool {
            return std.mem.order(u8, l.target, r.target) == .lt;
        }
    }.less);
    std.mem.sortUnstable([]const u8, drop_rels.items, {}, struct {
        fn less(_: void, l: []const u8, r: []const u8) bool {
            return std.mem.order(u8, l, r) == .lt;
        }
    }.less);

    return .{
        .fields = field_rules.items,
        .drop_fields = drop_fields.items,
        .relations = rel_rules.items,
        .drop_relations = drop_rels.items,
    };
}

pub const single_schema_magic = "BRSCHM02";

pub const EvolutionMode = enum {
    /// Zero Core index rebuild and zero canonical body rewrite: Core `NativeSchema`
    /// (`user_fields`, `kind_field`, `key_field`, field types/analyzers/vectors) and
    /// all existing field/relation values are unchanged (e.g. `default_ttl_ms`,
    /// `user_stored` toggle on non-raw-JSON fields, adding new relations, or
    /// widening an existing relation's `target_kind` to polymorphic).
    lightweight,
    /// Requires streaming canonical body rewrite and/or Core native index rebuild.
    full_rebuild,
};

pub const Definition = struct {
    storage: std.heap.ArenaAllocator,
    old: *Schema,
    next: *Schema,
    rules: Rules,
    bytes: []const u8,
    digest: [32]u8,

    /// Deterministically classify whether this schema transition can execute via
    /// the O(1) lightweight rebind path without scanning/rewriting bodies or
    /// rebuilding Core `Native` index parts (`ZS-357`).
    pub fn evolutionMode(self: *const Definition) EvolutionMode {
        if (!std.mem.eql(u8, self.old.kind, self.next.kind)) return .full_rebuild;
        if (!std.mem.eql(u8, &self.old.native.fingerprint(), &self.next.native.fingerprint())) return .full_rebuild;
        if (self.old.user_fields != self.next.user_fields or
            self.old.kind_field != self.next.kind_field or
            self.old.key_field != self.next.key_field) return .full_rebuild;
        if (self.rules.drop_fields.len != 0 or self.rules.drop_relations.len != 0) return .full_rebuild;

        for (self.rules.fields) |rule| {
            const src = rule.source orelse return .full_rebuild;
            if (!std.mem.eql(u8, src, rule.target)) return .full_rebuild;
            if (rule.missing != .absent) return .full_rebuild;
        }
        var matched_old_rels: usize = 0;
        for (self.rules.relations) |rule| {
            const src = rule.source orelse continue;
            if (!std.mem.eql(u8, src, rule.target)) return .full_rebuild;
            const src_rel = relation(self.old, src) catch return .full_rebuild;
            const dst_rel = relation(self.next, rule.target) catch return .full_rebuild;
            if (dst_rel.target_kind) |dk| {
                const sk = src_rel.target_kind orelse return .full_rebuild;
                if (!std.mem.eql(u8, sk, dk)) return .full_rebuild;
            }
            matched_old_rels += 1;
        }
        if (matched_old_rels != self.old.relations.len) return .full_rebuild;
        return .lightweight;
    }

    /// True when existing entities could fail transformation (e.g. `missing == .fail`,
    /// field copy/swap across distinct field options, narrowed relation `target_kind`,
    /// or changed Core `Native` schema) and therefore require a pre-append streaming
    /// validation pass.
    pub fn needsEntityValidation(self: *const Definition) bool {
        if (self.evolutionMode() == .lightweight) return false;
        for (self.rules.fields) |rule| {
            if (rule.missing == .fail) return true;
            if (rule.source) |src| {
                if (!std.mem.eql(u8, src, rule.target)) return true;
            }
        }
        for (self.rules.relations) |rule| {
            const src_name = rule.source orelse continue;
            const src_rel = relation(self.old, src_name) catch return true;
            const dst_rel = relation(self.next, rule.target) catch return true;
            if (dst_rel.target_kind) |dk| {
                if (src_rel.target_kind == null or !std.mem.eql(u8, src_rel.target_kind.?, dk)) return true;
            }
        }
        return !std.mem.eql(u8, &self.old.native.fingerprint(), &self.next.native.fingerprint());
    }

    pub fn create(a: A, old: *Schema, next: *Schema, rules: Rules) !Definition {
        try validate(a, old, next, rules);
        var w = codec.Writer{ .allocator = a };
        defer w.deinit();
        try w.bytes.appendSlice(a, "BRSCHEMA");
        try writeSchema(&w, old);
        try writeSchema(&w, next);
        try writeRules(&w, rules);
        return own(a, old, next, w.bytes.items);
    }

    fn own(a: A, old: *Schema, next: *Schema, bytes: []const u8) !Definition {
        var arena = std.heap.ArenaAllocator.init(a);
        errdefer arena.deinit();
        const storage = arena.allocator();
        const copy = try storage.dupe(u8, bytes);
        var r = codec.Reader{ .bytes = copy };
        _ = try r.take(8);
        try skipSchema(&r);
        try skipSchema(&r);
        const rules = try readRules(storage, &r);
        try r.end();
        const previous = try old.retain();
        errdefer previous.release();
        const target = try next.retain();
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(copy, &digest, .{});
        return .{ .storage = arena, .old = previous, .next = target, .rules = rules, .bytes = copy, .digest = digest };
    }

    pub fn decode(environment: *envs.Environment, bytes: []const u8, providers: []const Provider) !Definition {
        const a = environment.allocator;
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        var r = codec.Reader{ .bytes = bytes };
        if (!std.mem.eql(u8, try r.take(8), "BRSCHEMA")) return error.InvalidSchemaDefinition;
        const old = try readSchema(environment, arena.allocator(), &r, providers);
        defer old.release();
        const next = try readSchema(environment, arena.allocator(), &r, providers);
        defer next.release();
        const rules = try readRules(arena.allocator(), &r);
        try r.end();
        const out = try create(a, old, next, rules);
        errdefer {
            var owned = out;
            owned.deinit();
        }
        if (!std.mem.eql(u8, bytes, out.bytes)) return error.NonCanonicalSchemaDefinition;
        return out;
    }

    /// Encode a single `*Schema` snapshot (for durable `MetaState.put_schema` persistence).
    pub fn encodeSingleSchema(a: A, schema: *Schema) ![]u8 {
        var w = codec.Writer{ .allocator = a };
        defer w.deinit();
        try w.bytes.appendSlice(a, single_schema_magic);
        try writeSchema(&w, schema);
        return w.bytes.toOwnedSlice(a);
    }

    /// Decode a single persisted `*Schema` snapshot from `MetaState.schemas`.
    pub fn decodeSingleSchema(environment: *envs.Environment, bytes: []const u8, providers: []const Provider) !*Schema {
        var arena = std.heap.ArenaAllocator.init(environment.allocator);
        defer arena.deinit();
        var r = codec.Reader{ .bytes = bytes };
        if (!std.mem.eql(u8, try r.take(8), single_schema_magic)) return error.InvalidSchemaDefinition;
        const s = try readSchema(environment, arena.allocator(), &r, providers);
        errdefer s.release();
        try r.end();
        return s;
    }

    /// Transform canonical entity `FieldRow`s + `ReferenceRow`s from `self.old` -> `self.next`
    /// using `self.rules` into `target_alloc` (caller arena).
    pub fn transformCanonicalEntity(
        self: *const Definition,
        target_alloc: A,
        old_fields: []const effect.FieldRow,
        old_refs: []const effect.ReferenceRow,
    ) !struct { fields: []effect.FieldRow, references: []effect.ReferenceRow } {
        var out_fields: std.ArrayList(effect.FieldRow) = .empty;
        for (self.rules.fields) |rule| {
            const target_fid = try fieldId(self.next, rule.target);
            const target_def = self.next.native.borrow().field(target_fid);
            var matched: ?effect.FieldRow = null;
            if (rule.source) |src_name| {
                for (old_fields) |of| {
                    if (std.mem.eql(u8, of.name, src_name)) {
                        matched = of;
                        break;
                    }
                }
            }
            if (matched) |m| {
                const vals = try target_alloc.alloc([]const u8, m.values.len);
                for (m.values, vals) |v, *dst| dst.* = try target_alloc.dupe(u8, v);
                try out_fields.append(target_alloc, .{
                    .name = try target_alloc.dupe(u8, rule.target),
                    .type_tag = try target_alloc.dupe(u8, target_def.type.name()),
                    .values = vals,
                });
            } else {
                switch (rule.missing) {
                    .absent => {},
                    .fail => return error.InvalidSchemaTransform,
                    .value => |defaults| {
                        const vals = try target_alloc.alloc([]const u8, defaults.len);
                        for (defaults, vals) |v, *dst| dst.* = try target_alloc.dupe(u8, v);
                        try out_fields.append(target_alloc, .{
                            .name = try target_alloc.dupe(u8, rule.target),
                            .type_tag = try target_alloc.dupe(u8, target_def.type.name()),
                            .values = vals,
                        });
                    },
                }
            }
        }

        var out_refs: std.ArrayList(effect.ReferenceRow) = .empty;
        for (self.rules.relations) |rule| {
            const dst_rel = try relation(self.next, rule.target);
            if (rule.source) |src_name| {
                for (old_refs) |orr| {
                    if (std.mem.eql(u8, orr.name, src_name)) {
                        const tgts = try target_alloc.alloc(@import("../source/identity.zig").EntityKey, orr.targets.len);
                        for (orr.targets, tgts) |tk, *dst| {
                            if (dst_rel.target_kind) |dk| {
                                if (!std.mem.eql(u8, tk.kind, dk)) return error.InvalidSchemaTransform;
                            }
                            dst.* = .{
                                .kind = try target_alloc.dupe(u8, tk.kind),
                                .key = try target_alloc.dupe(u8, tk.key),
                            };
                        }
                        try out_refs.append(target_alloc, .{
                            .name = try target_alloc.dupe(u8, rule.target),
                            .targets = tgts,
                        });
                        break;
                    }
                }
            }
        }

        return .{
            .fields = try out_fields.toOwnedSlice(target_alloc),
            .references = try out_refs.toOwnedSlice(target_alloc),
        };
    }

    pub fn deinit(self: *Definition) void {
        self.old.release();
        self.next.release();
        self.storage.deinit();
        self.* = undefined;
    }
};

fn fieldId(schema: *Schema, name: []const u8) !u16 {
    const id = schema.native.borrow().fieldByName(name) orelse return error.InvalidSchemaTransform;
    if (id >= schema.user_fields) return error.InvalidSchemaTransform;
    return id;
}

fn relation(schema: *Schema, name: []const u8) !Reference {
    for (schema.relations) |value| if (std.mem.eql(u8, name, value.name)) return value;
    return error.InvalidSchemaTransform;
}

fn ordered(previous: ?[]const u8, value: []const u8) !void {
    if (value.len == 0 or (previous != null and std.mem.order(u8, previous.?, value) != .lt)) return error.NonCanonicalSchemaDefinition;
}

fn validate(a: A, old: *Schema, next: *Schema, rules: Rules) !void {
    if (!std.mem.eql(u8, old.kind, next.kind)) return error.InvalidSchemaDefinition;
    if (rules.fields.len != next.user_fields or rules.relations.len != next.relations.len) return error.InvalidSchemaTransform;
    var prior: ?[]const u8 = null;
    for (rules.fields) |field| {
        try ordered(prior, field.target);
        prior = field.target;
        const target_fid = try fieldId(next, field.target);
        const target = next.native.borrow().field(target_fid);
        if (field.source) |name| {
            const input = old.native.borrow().field(try fieldId(old, name));
            if (input.type != target.type or input.multi_valued != target.multi_valued or input.dimensions != target.dimensions or input.vector_kind != target.vector_kind or input.vector_datatype != target.vector_datatype) return error.InvalidSchemaTransform;
        }
        if (field.missing == .value) {
            const values = field.missing.value;
            if (!target.multi_valued and values.len != 1) return error.InvalidSchemaTransform;
            try next.validateStoredFieldValues(a, target_fid, values);
        }
    }
    prior = null;
    for (rules.drop_fields) |name| {
        try ordered(prior, name);
        prior = name;
        _ = try fieldId(old, name);
        for (rules.fields) |field| if (field.source) |source| if (std.mem.eql(u8, source, name)) return error.InvalidSchemaTransform;
    }
    for (old.native.borrow().fields.items[0..old.user_fields]) |field| {
        var used = false;
        for (rules.fields) |rule| if (rule.source) |source| {
            if (std.mem.eql(u8, source, field.name)) used = true;
        };
        for (rules.drop_fields) |name| if (std.mem.eql(u8, name, field.name)) {
            used = true;
        };
        if (!used) return error.InvalidSchemaTransform;
    }
    prior = null;
    for (rules.relations) |rule| {
        try ordered(prior, rule.target);
        prior = rule.target;
        const dst_rel = try relation(next, rule.target);
        if (rule.source) |source| {
            const src_rel = try relation(old, source);
            if (src_rel.target_kind) |sk| {
                if (dst_rel.target_kind) |dk| {
                    if (!std.mem.eql(u8, sk, dk)) return error.InvalidSchemaTransform;
                }
            }
        }
    }
    prior = null;
    for (rules.drop_relations) |name| {
        try ordered(prior, name);
        prior = name;
        _ = try relation(old, name);
        for (rules.relations) |rule| if (rule.source) |source| if (std.mem.eql(u8, source, name)) return error.InvalidSchemaTransform;
    }
    for (old.relations) |ref| {
        var used = false;
        for (rules.relations) |rule| if (rule.source) |source| {
            if (std.mem.eql(u8, source, ref.name)) used = true;
        };
        for (rules.drop_relations) |name| if (std.mem.eql(u8, name, ref.name)) {
            used = true;
        };
        if (!used) return error.InvalidSchemaTransform;
    }
}

fn writeSchema(w: *codec.Writer, schema: *Schema) !void {
    const base_fields = schema.native.borrow().fields.items[0..schema.user_fields];
    const user_fields_copy = try w.allocator.alloc(@TypeOf(base_fields[0]), base_fields.len);
    defer w.allocator.free(user_fields_copy);
    for (base_fields, user_fields_copy, 0..) |f, *dst, i| {
        dst.* = f;
        // Restore caller-declared `.stored` flags before manifest serialization so
        // `user_stored` survives Meta-Raft replication, checkpoints, warm restarts,
        // snapshots, and schema evolutions with zero wire format change (`ZS-301`).
        dst.stored = schema.isUserStored(@intCast(i));
    }
    var user = schema.native.borrow().*;
    user.fields.items = user_fields_copy;
    const bytes = try manifest.encodeView(w.allocator, .{ .schema = &user, .segments = &.{} });
    defer w.allocator.free(bytes);
    try w.blob(schema.kind);
    try w.bytes.appendSlice(w.allocator, &schema.fingerprint);
    try w.blob(bytes);
    try w.int(u32, std.math.cast(u32, schema.relations.len) orelse return error.InvalidSchemaDefinition);
    for (schema.relations) |ref| {
        try w.blob(ref.name);
        try w.int(u8, @intFromBool(ref.target_kind != null));
        if (ref.target_kind) |kind| try w.blob(kind);
    }
    try w.int(u64, schema.default_ttl_ms);
}

fn skipSchema(r: *codec.Reader) !void {
    _ = try r.blob();
    _ = try r.take(32);
    _ = try r.blob();
    const count = try r.count(5);
    for (0..count) |_| {
        _ = try r.blob();
        switch (try r.int(u8)) {
            0 => {},
            1 => {
                _ = try r.blob();
            },
            else => return error.InvalidSchemaDefinition,
        }
    }
    _ = try r.int(u64);
}

fn readSchema(environment: *envs.Environment, a: A, r: *codec.Reader, providers: []const Provider) !*Schema {
    const kind = try r.blob();
    const expected = (try r.take(32))[0..32].*;
    var native = try manifest.decode(environment.allocator, try r.blob(), providers);
    defer native.deinit();
    if (native.segments.items.len != 0) return error.InvalidSchemaDefinition;
    const refs = try a.alloc(Reference, try r.count(5));
    for (refs) |*ref| {
        const name = try r.blob();
        const target: ?[]const u8 = switch (try r.int(u8)) {
            0 => null,
            1 => try r.blob(),
            else => return error.InvalidSchemaDefinition,
        };
        ref.* = .{ .name = name, .target_kind = target };
    }
    const default_ttl_ms = try r.int(u64);
    const schema = try Schema.createWithOptions(environment, kind, &native.schema, refs, .{ .default_ttl_ms = default_ttl_ms });
    errdefer schema.release();
    if (!std.mem.eql(u8, &schema.fingerprint, &expected)) return error.InvalidSchemaDefinition;
    return schema;
}

fn writeNames(w: *codec.Writer, names: []const []const u8) !void {
    try w.int(u32, std.math.cast(u32, names.len) orelse return error.InvalidSchemaDefinition);
    for (names) |name| try w.blob(name);
}

fn readNames(a: A, r: *codec.Reader) ![]const []const u8 {
    const names = try a.alloc([]const u8, try r.count(4));
    for (names) |*name| name.* = try r.blob();
    return names;
}

fn writeRules(w: *codec.Writer, rules: Rules) !void {
    try w.int(u32, std.math.cast(u32, rules.fields.len) orelse return error.InvalidSchemaDefinition);
    for (rules.fields) |field| {
        try w.blob(field.target);
        try w.int(u8, @intFromBool(field.source != null));
        if (field.source) |name| try w.blob(name);
        switch (field.missing) {
            .absent => try w.int(u8, 0),
            .fail => try w.int(u8, 1),
            .value => |values| {
                try w.int(u8, 2);
                try writeNames(w, values);
            },
        }
    }
    try writeNames(w, rules.drop_fields);
    try w.int(u32, std.math.cast(u32, rules.relations.len) orelse return error.InvalidSchemaDefinition);
    for (rules.relations) |rule| {
        try w.blob(rule.target);
        try w.int(u8, @intFromBool(rule.source != null));
        if (rule.source) |name| try w.blob(name);
    }
    try writeNames(w, rules.drop_relations);
}

fn readRules(a: A, r: *codec.Reader) !Rules {
    const fields = try a.alloc(Field, try r.count(6));
    for (fields) |*field| {
        const target = try r.blob();
        const source: ?[]const u8 = switch (try r.int(u8)) {
            0 => null,
            1 => try r.blob(),
            else => return error.InvalidSchemaDefinition,
        };
        const missing: Missing = switch (try r.int(u8)) {
            0 => .absent,
            1 => .fail,
            2 => .{ .value = try readNames(a, r) },
            else => return error.InvalidSchemaDefinition,
        };
        field.* = .{ .target = target, .source = source, .missing = missing };
    }
    const drop_fields = try readNames(a, r);
    const relations = try a.alloc(Relation, try r.count(5));
    for (relations) |*rule| {
        const target = try r.blob();
        const source: ?[]const u8 = switch (try r.int(u8)) {
            0 => null,
            1 => try r.blob(),
            else => return error.InvalidSchemaDefinition,
        };
        rule.* = .{ .target = target, .source = source };
    }
    const drop_relations = try readNames(a, r);
    return .{ .fields = fields, .drop_fields = drop_fields, .relations = relations, .drop_relations = drop_relations };
}

test "SchemaDef roundtrips canonical BRSCHEMA definition and transforms entities" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const env = try envs.Environment.create(a, io, null);
    defer env.destroy() catch unreachable;

    var m1 = @import("wimble_kernel").model.schema.Schema.init(a);
    defer m1.deinit();
    _ = try m1.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });

    var m2 = @import("wimble_kernel").model.schema.Schema.init(a);
    defer m2.deinit();
    _ = try m2.addField(.{ .name = "tag", .type = .string, .indexed = true, .stored = true, .fast = true });
    _ = try m2.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });

    const s1 = try Schema.create(env, "item", &m1, &.{});
    defer s1.release();
    const s2 = try Schema.create(env, "item", &m2, &.{});
    defer s2.release();

    const def_vals = [_][]const u8{"v2"};
    var def = try Definition.create(a, s1, s2, .{
        .fields = &.{
            .{ .target = "tag", .source = null, .missing = .{ .value = &def_vals } },
            .{ .target = "title", .source = "title", .missing = .absent },
        },
    });
    defer def.deinit();

    var decoded = try Definition.decode(env, def.bytes, &.{});
    defer decoded.deinit();
    try std.testing.expectEqualSlices(u8, &def.digest, &decoded.digest);

    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const old_vals = [_][]const u8{"hello world"};
    const out = try decoded.transformCanonicalEntity(arena.allocator(), &.{.{ .name = "title", .type_tag = "text", .values = &old_vals }}, &.{});
    try std.testing.expectEqual(@as(usize, 2), out.fields.len);
    try std.testing.expectEqualStrings("tag", out.fields[0].name);
    try std.testing.expectEqualStrings("v2", out.fields[0].values[0]);
    try std.testing.expectEqualStrings("title", out.fields[1].name);
    try std.testing.expectEqualStrings("hello world", out.fields[1].values[0]);

    // ZS-323: Parameterized token filters (ngram / edge_ngram / word_delimiter) + query_analyzer
    // survive BRSCHM02 single-schema encoding and preserve exact Schema.fingerprint.
    var m_tf = @import("wimble_kernel").model.schema.Schema.init(a);
    defer m_tf.deinit();
    try m_tf.registerAnalyzer(.{
        .name = "ac_idx",
        .chain = .{
            .tokenizer = .standard,
            .filters = &.{ .word_delimiter, .ascii_lowercase, .edge_ngram },
            .edge_ngram = .{ .min_gram = 2, .max_gram = 8 },
            .word_delimiter = .{ .catenate_words = true },
        },
    });
    try m_tf.registerAnalyzer(.{
        .name = "ac_qry",
        .chain = .{
            .tokenizer = .standard,
            .filters = &.{ .word_delimiter, .ascii_lowercase },
            .word_delimiter = .{},
        },
    });
    _ = try m_tf.addField(.{
        .name = "sku",
        .type = .text,
        .analyzer = "ac_idx",
        .query_analyzer = "ac_qry",
        .offsets = true,
        .index_graph = .{ .mode = .flatten },
    });
    const s_tf = try Schema.create(env, "product", &m_tf, &.{});
    defer s_tf.release();
    const enc_tf = try Definition.encodeSingleSchema(a, s_tf);
    defer a.free(enc_tf);
    const dec_tf = try Definition.decodeSingleSchema(env, enc_tf, &.{});
    defer dec_tf.release();
    try std.testing.expectEqualSlices(u8, &s_tf.fingerprint, &dec_tf.fingerprint);
    const dec_an = dec_tf.native.borrow().analyzerDefinition("ac_idx").?;
    try std.testing.expectEqual(@as(u16, 2), dec_an.chain.edge_ngram.?.min_gram);
    try std.testing.expectEqual(@as(u16, 8), dec_an.chain.edge_ngram.?.max_gram);
    try std.testing.expect(dec_an.chain.word_delimiter.?.catenate_words);
}

test "ZS-357 schema_def validates single-value/vector/term defaults and classifies lightweight vs full_rebuild" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const env = try envs.Environment.create(a, io, null);
    defer env.destroy() catch unreachable;
    const model_schema = @import("wimble_kernel").model.schema;

    var m1 = model_schema.Schema.init(a);
    defer m1.deinit();
    _ = try m1.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    _ = try m1.addField(.{ .name = "meta", .type = .json, .indexed = true, .stored = true });
    const rels_v1 = [_]Reference{.{ .name = "author", .target_kind = "person" }};
    const s1 = try Schema.createWithOptions(env, "item", &m1, &rels_v1, .{ .default_ttl_ms = 0 });
    defer s1.release();

    // 1. Reject 0-value single-valued default, invalid vector defaults, and overlong string term defaults.
    {
        var m_bad = model_schema.Schema.init(a);
        defer m_bad.deinit();
        _ = try m_bad.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
        _ = try m_bad.addField(.{ .name = "meta", .type = .json, .indexed = true, .stored = true });
        _ = try m_bad.addField(.{ .name = "tag", .type = .string, .indexed = true, .stored = true, .multi_valued = false });
        _ = try m_bad.addField(.{ .name = "emb", .type = .vector, .vector_kind = .dense, .dimensions = 2, .metric = .cosine, .vector_datatype = .float16 });
        const s_bad = try Schema.create(env, "item", &m_bad, &rels_v1);
        defer s_bad.release();

        // 0-value single-valued default -> InvalidSchemaTransform
        const empty_vals = [_][]const u8{};
        try std.testing.expectError(error.InvalidSchemaTransform, Definition.create(a, s1, s_bad, .{
            .fields = &.{
                .{ .target = "emb", .source = null, .missing = .absent },
                .{ .target = "meta", .source = "meta", .missing = .absent },
                .{ .target = "tag", .source = null, .missing = .{ .value = &empty_vals } },
                .{ .target = "title", .source = "title", .missing = .absent },
            },
            .relations = &.{.{ .target = "author", .source = "author" }},
        }));

        // Zero-norm cosine vector default -> error (rejected BEFORE BRSHDSCH!)
        const zero_vec = [_][]const u8{"[0.0, 0.0]"};
        try std.testing.expectError(error.InvalidVector, Definition.create(a, s1, s_bad, .{
            .fields = &.{
                .{ .target = "emb", .source = null, .missing = .{ .value = &zero_vec } },
                .{ .target = "meta", .source = "meta", .missing = .absent },
                .{ .target = "tag", .source = null, .missing = .absent },
                .{ .target = "title", .source = "title", .missing = .absent },
            },
            .relations = &.{.{ .target = "author", .source = "author" }},
        }));

        // Overlong `.string` term default (> 32766 bytes) -> error.TermTooLong
        const huge_term = try a.alloc(u8, 40_000);
        defer a.free(huge_term);
        @memset(huge_term, 'x');
        const huge_vals = [_][]const u8{huge_term};
        try std.testing.expectError(error.TermTooLong, Definition.create(a, s1, s_bad, .{
            .fields = &.{
                .{ .target = "emb", .source = null, .missing = .absent },
                .{ .target = "meta", .source = "meta", .missing = .absent },
                .{ .target = "tag", .source = null, .missing = .{ .value = &huge_vals } },
                .{ .target = "title", .source = "title", .missing = .absent },
            },
            .relations = &.{.{ .target = "author", .source = "author" }},
        }));
    }

    // 2. `.lightweight` classification: default_ttl_ms + user_stored toggle on `.text` +
    //    adding new relation + widening existing relation `target_kind` to null!
    {
        var m_lw = model_schema.Schema.init(a);
        defer m_lw.deinit();
        _ = try m_lw.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = false });
        _ = try m_lw.addField(.{ .name = "meta", .type = .json, .indexed = true, .stored = true });
        const rels_lw = [_]Reference{
            .{ .name = "author", .target_kind = null },
            .{ .name = "reviewer", .target_kind = "person" },
        };
        const s_lw = try Schema.createWithOptions(env, "item", &m_lw, &rels_lw, .{ .default_ttl_ms = 60_000 });
        defer s_lw.release();
        var def_lw = try Definition.create(a, s1, s_lw, .{
            .fields = &.{
                .{ .target = "meta", .source = "meta", .missing = .absent },
                .{ .target = "title", .source = "title", .missing = .absent },
            },
            .relations = &.{
                .{ .target = "author", .source = "author" },
                .{ .target = "reviewer", .source = null },
            },
        });
        defer def_lw.deinit();
        try std.testing.expectEqual(EvolutionMode.lightweight, def_lw.evolutionMode());
        try std.testing.expect(!def_lw.needsEntityValidation());
    }

    // 3. `.full_rebuild` classification: toggling `.stored` on non-analyzed `.json` changes Core NativeSchema,
    //    adding a field shifts kind_field/key_field, and `missing = .fail` requires entity scan.
    {
        var m_json_stored = model_schema.Schema.init(a);
        defer m_json_stored.deinit();
        _ = try m_json_stored.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
        _ = try m_json_stored.addField(.{ .name = "meta", .type = .json, .indexed = true, .stored = false });
        const s_js = try Schema.create(env, "item", &m_json_stored, &rels_v1);
        defer s_js.release();
        var def_js = try Definition.create(a, s1, s_js, .{
            .fields = &.{
                .{ .target = "meta", .source = "meta", .missing = .absent },
                .{ .target = "title", .source = "title", .missing = .absent },
            },
            .relations = &.{.{ .target = "author", .source = "author" }},
        });
        defer def_js.deinit();
        try std.testing.expectEqual(EvolutionMode.full_rebuild, def_js.evolutionMode());
    }
    {
        var def_fail = try Definition.create(a, s1, s1, .{
            .fields = &.{
                .{ .target = "meta", .source = "meta", .missing = .absent },
                .{ .target = "title", .source = "title", .missing = .fail },
            },
            .relations = &.{.{ .target = "author", .source = "author" }},
        });
        defer def_fail.deinit();
        try std.testing.expectEqual(EvolutionMode.full_rebuild, def_fail.evolutionMode());
        try std.testing.expect(def_fail.needsEntityValidation());
    }

    // 4. Duplicated relation copy (`coauthor <- author`) MUST classify as `.full_rebuild`
    //    so canonical bodies are rewritten and reverse edges are emitted for `coauthor`.
    {
        const rels_copy = [_]Reference{
            .{ .name = "author", .target_kind = "person" },
            .{ .name = "coauthor", .target_kind = "person" },
        };
        const s_copy = try Schema.create(env, "item", &m1, &rels_copy);
        defer s_copy.release();
        var def_copy = try Definition.create(a, s1, s_copy, .{
            .fields = &.{
                .{ .target = "meta", .source = "meta", .missing = .absent },
                .{ .target = "title", .source = "title", .missing = .absent },
            },
            .relations = &.{
                .{ .target = "author", .source = "author" },
                .{ .target = "coauthor", .source = "author" },
            },
        });
        defer def_copy.deinit();
        try std.testing.expectEqual(EvolutionMode.full_rebuild, def_copy.evolutionMode());
    }

    // 5. Field copy/swap across distinct field options under identical `native.fingerprint()`
    //    MUST require `.full_rebuild` AND `needsEntityValidation() == true`.
    {
        var m_swap = model_schema.Schema.init(a);
        defer m_swap.deinit();
        _ = try m_swap.addField(.{ .name = "a", .type = .string, .indexed = false, .stored = true });
        _ = try m_swap.addField(.{ .name = "b", .type = .string, .indexed = true, .stored = true });
        const s_swap = try Schema.create(env, "item", &m_swap, &.{});
        defer s_swap.release();
        var def_swap = try Definition.create(a, s_swap, s_swap, .{
            .fields = &.{
                .{ .target = "a", .source = "b", .missing = .absent },
                .{ .target = "b", .source = "a", .missing = .absent },
            },
            .relations = &.{},
        });
        defer def_swap.deinit();
        try std.testing.expectEqual(EvolutionMode.full_rebuild, def_swap.evolutionMode());
        try std.testing.expect(def_swap.needsEntityValidation());
    }
}

test "ZS-380 compileJsonRules unifies partial synthesis, lossless 64-bit u64/binary defaults, and legacy value syntax" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const env = try envs.Environment.create(a, io, null);
    defer env.destroy() catch unreachable;

    var m_old = model.Schema.init(a);
    defer m_old.deinit();
    _ = try m_old.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    _ = try m_old.addField(.{ .name = "legacy", .type = .string, .indexed = true, .stored = true });
    const old_rels = [_]Reference{.{ .name = "author", .target_kind = "person" }};
    const s_old = try Schema.create(env, "doc", &m_old, &old_rels);
    defer s_old.release();

    var m_next = model.Schema.init(a);
    defer m_next.deinit();
    _ = try m_next.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    _ = try m_next.addField(.{ .name = "big_id", .type = .u64, .indexed = true, .stored = true, .fast = true });
    _ = try m_next.addField(.{ .name = "raw_bin", .type = .binary, .indexed = false, .stored = true });
    const next_rels = [_]Reference{.{ .name = "author", .target_kind = "person" }};
    const s_next = try Schema.create(env, "doc", &m_next, &next_rels);
    defer s_next.release();

    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();

    // Partial rules object (`relations` and `drop_relations` omitted -> auto-synthesized!),
    // lossless 64-bit u64 via `.parse_numbers = false`, and base64-decoded `.binary` default (`"AQID"` -> `\x01\x02\x03`).
    const raw_json =
        \\{
        \\  "fields": [
        \\    { "target": "title", "source": "title", "missing": "absent" },
        \\    { "target": "big_id", "source": null, "missing": { "value": [18446744073709551615] } },
        \\    { "target": "raw_bin", "source": null, "missing": { "value": ["AQID"] } }
        \\  ],
        \\  "drop_fields": ["legacy"]
        \\}
    ;
    const parsed = try std.json.parseFromSliceLeaky(JsonRulesSpec, aa, raw_json, .{
        .ignore_unknown_fields = false,
        .parse_numbers = false,
        .allocate = .alloc_always,
    });
    const compiled = try compileJsonRules(aa, s_old, s_next, parsed);
    var def = try Definition.create(a, s_old, s_next, compiled);
    defer def.deinit();

    // Lexicographical order: `big_id`, `raw_bin`, `title`
    try std.testing.expectEqualStrings("big_id", def.rules.fields[0].target);
    try std.testing.expectEqualStrings("18446744073709551615", def.rules.fields[0].missing.value[0]);
    try std.testing.expectEqualStrings("raw_bin", def.rules.fields[1].target);
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3 }, def.rules.fields[1].missing.value[0]);
    try std.testing.expectEqual(@as(usize, 1), def.rules.relations.len);
    try std.testing.expectEqualStrings("author", def.rules.relations[0].target);
    try std.testing.expectEqualStrings("author", def.rules.relations[0].source.?);
}
