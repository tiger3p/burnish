//! Immutable source schema and original-input preparation. Core owns value
//! validation and native measurement; references never perform target RPCs.
const std = @import("std");
const envs = @import("../../runtime/environment.zig");
const effects = @import("effect.zig");
const input = @import("input_digest.zig");
const model = @import("wimble_kernel").model.schema;
const document = @import("wimble_kernel").model.document;
const NativeSchema = @import("wimble_kernel").index.catalog.native_schema.NativeSchema;
const CorePrepared = @import("wimble_kernel").index.prepare.document.Prepared;
const core_terms = @import("wimble_kernel").storage.terms;
const core_analysis = @import("wimble_kernel").analysis.analyzer;
const core_execution = @import("wimble_kernel").runtime.execution;
const PreparedRow = @import("wimble_kernel").values.prepared_row.PreparedRow;
const Field = document.Field;
const FieldValue = document.Value;
const A = std.mem.Allocator;
const values = @import("../../protocol/client/value.zig");
const Value = values.Value;
pub const Reference = struct { name: []const u8, target_kind: ?[]const u8 = null };
pub const Prepared = struct {
    schema: *Schema,
    arena: std.heap.ArenaAllocator,
    change: effects.Change,
    body: ?*input.PreparedBody,
    pub fn deinit(self: *Prepared) void {
        self.arena.deinit();
        if (self.body) |body| body.destroy();
        self.schema.release();
        self.* = undefined;
    }
};
pub const Schema = struct {
    environment: ?envs.Lease,
    references: std.atomic.Value(usize) = .init(1),
    storage: std.heap.ArenaAllocator,
    kind: []const u8,
    native: *NativeSchema,
    user_fields: u16,
    /// Original caller-declared `.stored` flags for `0..user_fields` captured BEFORE
    /// single-SSOT deduplication strips Core `.store`, preserved across `schema_def`
    /// serialization and hashed into `fingerprint` (`ZS-301`).
    user_stored: []const bool,
    kind_field: u16,
    key_field: u16,
    has_sparse: bool = false,
    /// Schema-wide default relative TTL in milliseconds (`0` = no default expiration).
    default_ttl_ms: u64 = 0,
    relations: []const Reference,
    fingerprint: [32]u8,
    pub const CreateOptions = struct {
        default_ttl_ms: u64 = 0,
    };
    pub fn isUserStored(self: *const Schema, fid: u16) bool {
        return fid < self.user_stored.len and self.user_stored[fid];
    }
    pub fn create(environment: *envs.Environment, kind: []const u8, source: *const model.Schema, references: []const Reference) !*Schema {
        return createWithOptions(environment, kind, source, references, .{});
    }
    pub fn createWithOptions(environment: *envs.Environment, kind: []const u8, source: *const model.Schema, references: []const Reference, opts: CreateOptions) !*Schema {
        if (kind.len == 0) return error.InvalidEntityKind;
        var lease: ?envs.Lease = try environment.retain();
        errdefer envs.Lease.release(&lease);
        const a = lease.?.allocator();
        const self = try a.create(Schema);
        errdefer a.destroy(self);
        self.* = .{ .environment = lease, .storage = .init(a), .kind = undefined, .native = undefined, .user_fields = source.numFields(), .user_stored = &.{}, .kind_field = undefined, .key_field = undefined, .has_sparse = false, .default_ttl_ms = opts.default_ttl_ms, .relations = undefined, .fingerprint = undefined };
        errdefer self.storage.deinit();
        for (0..source.numFields()) |i| {
            const def = source.field(@intCast(i));
            if (def.type == .vector and def.vector_kind == .sparse) {
                self.has_sparse = true;
                break;
            }
        }
        const scratch = self.storage.allocator();
        self.kind = try scratch.dupe(u8, kind);
        const user_stored = try scratch.alloc(bool, source.numFields());
        for (0..source.numFields()) |i| {
            user_stored[i] = source.field(@intCast(i)).stored;
        }
        self.user_stored = user_stored;
        var copy = try source.clone(a);
        defer copy.deinit();
        // Vespa-style single-SSOT deduplication (`ZS-301`): every canonical entity body
        // is persisted ONCE in `BodyStore` (`BRBODY02`). Strip Core `.store` on ALL user
        // fields (including `offsets = true` `.text`, `.vector` which otherwise JSON-stringifies
        // floats into `.store`, `.string`, `.binary`, numerics, spatial/ip, and analyzed `.json`)
        // EXCEPT non-analyzed `.json` (`!def.json_options.analyzed_strings`), where Core
        // `json_fields.encodeStored` omits inline source from `.bin` columns to avoid bloating
        // `.bin` scans (`core/values/typed.zig:146,156`). Both `inspect_source.zig` (Point-GET,
        // `_source`, `highlightPreparedWithValues`) and `model_features.zig` serve `isUserStored`
        // fields directly from `BodyStore`.
        for (copy.fields.items) |*def| {
            if (!(def.type == .json and !def.json_options.analyzed_strings)) def.stored = false;
        }
        self.kind_field = try addRole(scratch, &copy, .kind);
        self.key_field = try addRole(scratch, &copy, .key);
        self.native = try NativeSchema.take(&copy);
        errdefer self.native.release();
        const relations = try scratch.alloc(Reference, references.len);
        for (references, relations) |reference, *owned| {
            if (reference.name.len == 0 or source.fieldByName(reference.name) != null) return error.InvalidReferenceField;
            owned.* = .{ .name = try scratch.dupe(u8, reference.name), .target_kind = if (reference.target_kind) |target| try scratch.dupe(u8, target) else null };
            if (owned.target_kind) |target| if (target.len == 0) return error.InvalidEntityKind;
        }
        std.mem.sort(Reference, relations, {}, struct {
            fn less(_: void, l: Reference, r: Reference) bool {
                return std.mem.order(u8, l.name, r.name) == .lt;
            }
        }.less);
        var hash = std.crypto.hash.sha2.Sha256.init(.{});
        hash.update("burnish-source-schema-v1");
        blob(&hash, kind);
        hash.update(&self.native.fingerprint());
        for (user_stored) |u| hash.update(&.{@intFromBool(u)});
        for (relations, 0..) |reference, i| {
            if (i != 0 and std.mem.eql(u8, relations[i - 1].name, reference.name)) return error.DuplicateReference;
            blob(&hash, reference.name);
            hash.update(&.{@intFromBool(reference.target_kind != null)});
            if (reference.target_kind) |target| blob(&hash, target);
        }
        if (opts.default_ttl_ms != 0) {
            hash.update("default_ttl_ms");
            var ttl_le: [8]u8 = undefined;
            std.mem.writeInt(u64, &ttl_le, opts.default_ttl_ms, .little);
            hash.update(&ttl_le);
        }
        self.relations = relations;
        self.fingerprint = hash.finalResult();
        return self;
    }
    fn blob(hash: *std.crypto.hash.sha2.Sha256, bytes: []const u8) void {
        var size: [8]u8 = undefined;
        std.mem.writeInt(u64, &size, bytes.len, .little);
        hash.update(&size);
        hash.update(bytes);
    }
    fn addRole(a: A, schema: *model.Schema, role: enum { kind, key }) !u16 {
        var ordinal: usize = 0;
        while (true) : (ordinal += 1) {
            const name = try std.fmt.allocPrint(a, "\x00burnish.{s}.{d}", .{ @tagName(role), ordinal });
            if (schema.fieldByName(name) == null) return schema.addField(.{ .name = name, .type = if (role == .key) .binary else .string, .indexed = false, .stored = false, .fast = true });
        }
    }
    pub fn retain(self: *Schema) !*Schema {
        var current = self.references.load(.acquire);
        while (true) {
            if (current == std.math.maxInt(usize)) return error.TooManyReaders;
            if (self.references.cmpxchgWeak(current, current + 1, .acq_rel, .acquire)) |actual| current = actual else return self;
        }
    }
    pub fn release(self: *Schema) void {
        if (self.references.fetchSub(1, .acq_rel) != 1) return;
        const a = self.environment.?.allocator();
        var lease = self.environment;
        self.native.release();
        self.storage.deinit();
        a.destroy(self);
        envs.Lease.release(&lease);
    }
    fn relation(self: *Schema, name: []const u8) !Reference {
        var low: usize = 0;
        var high = self.relations.len;
        while (low < high) {
            const mid = low + (high - low) / 2;
            switch (std.mem.order(u8, self.relations[mid].name, name)) {
                .lt => low = mid + 1,
                .gt => high = mid,
                .eq => return self.relations[mid],
            }
        }
        return error.UnknownReference;
    }
    fn fieldId(self: *Schema, name: []const u8) !u16 {
        const id = self.native.borrow().fieldByName(name) orelse return error.UnknownField;
        if (id >= self.user_fields) return error.UnknownField;
        return id;
    }
    /// True when any indexed `.text` field uses an external tokenizer plugin,
    /// index-time synonyms, or graph flattening (meaning deterministic per-document
    /// analysis/token-graph errors can arise at index time).
    pub fn hasExternalOrGraphText(self: *const Schema) bool {
        const core = self.native.borrow();
        for (0..self.user_fields) |i| {
            const def = core.field(@intCast(i));
            if (!def.indexed or def.type != .text) continue;
            if (def.index_synonyms.len != 0 or def.index_graph.mode == .flatten) return true;
            if (def.analysis_chain) |c| {
                if (c.tokenizer == .external) return true;
            }
        }
        return false;
    }

    fn fieldValueId(self: *Schema, value: Value) !u16 {
        if (value == .string) return self.fieldId(value.string);
        if (value != .binary) return error.InvalidClear;
        for (0..self.user_fields) |i| {
            const id: u16 = @intCast(i);
            if (value.textEquals(self.native.borrow().field(id).name)) return id;
        }
        return error.UnknownField;
    }
    /// Validates schema, field types, UTF-8, vector storage conversion, term
    /// length limits, and canonical input byte cap without running full lexical
    /// analysis. ReadReplica owns the single NativePlan creation.
    pub fn prepare(self: *Schema, a: A, header: input.Header, body: ?*const input.PreparedBody, before_present: bool, native_bytes: usize) !Prepared {
        if (!std.mem.eql(u8, header.key.kind, self.kind)) return error.WrongEntityKind;
        if (header.schema_constraint) |expected| if (!std.mem.eql(u8, &expected, &self.fingerprint)) return error.SchemaChanged;
        const lease = try self.retain();
        errdefer lease.release();
        var arena = std.heap.ArenaAllocator.init(a);
        errdefer arena.deinit();
        const scratch = arena.allocator();
        if (header.operation == .delete) {
            if (body != null) return error.UnexpectedBody;
            return .{ .schema = lease, .arena = arena, .change = .delete, .body = null };
        }
        const owned_body = try (body orelse return error.MissingBody).retain();
        errdefer owned_body.destroy();
        const root = owned_body.value();
        if (root.* != .object) return error.InvalidDocument;
        var properties = root.object.iterator();
        while (properties.next()) |property| {
            const name = property.key_ptr.*;
            const allowed = std.mem.eql(u8, name, "fields") or
                std.mem.eql(u8, name, "ttl_ms") or
                std.mem.eql(u8, name, "expires_at_ms") or
                if (header.operation == .put) std.mem.eql(u8, name, "references") else (std.mem.eql(u8, name, "clear") or std.mem.eql(u8, name, "inc") or std.mem.eql(u8, name, "reference_edits"));
            if (!allowed) return error.UnknownInputProperty;
        }
        const ttl_directive = try parseTtlDirective(scratch, root.object);
        var rows: std.ArrayList(effects.FieldRow) = .empty;
        var validated_fields: std.ArrayList(Field) = .empty;
        if (root.object.get("fields")) |fields| {
            if (fields != .object) return error.InvalidFields;
            var iterator = fields.object.iterator();
            while (iterator.next()) |entry| {
                const name = entry.key_ptr.*;
                const fid = try self.fieldId(name);
                const def = self.native.borrow().field(fid);
                const value = entry.value_ptr.*;
                const count: usize = if (!def.multi_valued) 1 else switch (value) {
                    .array => |list| list.items.len,
                    .packed_numbers => |p| p.count,
                    else => return error.ExpectedMultiValueArray,
                };
                const encoded = try scratch.alloc([]const u8, count);
                const typed = try scratch.alloc(Field, count);
                var number_scratch: values.NumberScratch = .{};
                for (encoded, typed, 0..) |*out, *t, i| {
                    const v: Value = if (!def.multi_valued) value else switch (value) {
                        .array => |list| list.items[i],
                        .packed_numbers => |p| .{ .decimal = try number_scratch.get(p, i) },
                        else => unreachable,
                    };
                    out.* = try stored(scratch, def, v);
                    t.* = .{ .field = fid, .value = try FieldValue.fromStored(scratch, def, out.*) };
                }
                if (header.operation != .put and def.canUpdateColumn()) {
                    const row = try PreparedRow.prepare(a, self.native, fid, typed);
                    row.release();
                } else {
                    try validated_fields.appendSlice(scratch, typed);
                }
                try rows.append(scratch, .{ .name = name, .type_tag = def.type.name(), .values = encoded });
            }
        }
        std.mem.sort(effects.FieldRow, rows.items, {}, rowLess);
        var change: effects.Change = undefined;
        var native_needed = header.operation == .put;
        if (header.operation == .put) {
            var references: std.ArrayList(effects.ReferenceRow) = .empty;
            if (root.object.get("references")) |refs| {
                if (refs != .object) return error.InvalidReferences;
                var iterator = refs.object.iterator();
                while (iterator.next()) |entry| {
                    const definition = try self.relation(entry.key_ptr.*);
                    if (entry.value_ptr.* != .array) return error.InvalidReferences;
                    var targets: std.ArrayList(effects.identity.EntityKey) = .empty;
                    try targets.ensureTotalCapacity(scratch, entry.value_ptr.array.items.len);
                    for (entry.value_ptr.array.items) |value| targets.appendAssumeCapacity(try referenceTarget(scratch, definition, value));
                    std.mem.sort(effects.identity.EntityKey, targets.items, {}, keyLess);
                    var unique: usize = 0;
                    for (targets.items) |key| if (unique == 0 or effects.identity.order(targets.items[unique - 1], key) != .eq) {
                        targets.items[unique] = key;
                        unique += 1;
                    };
                    try references.append(scratch, .{ .name = definition.name, .targets = targets.items[0..unique] });
                }
            }
            std.mem.sort(effects.ReferenceRow, references.items, {}, struct {
                fn less(_: void, l: effects.ReferenceRow, r: effects.ReferenceRow) bool {
                    return std.mem.order(u8, l.name, r.name) == .lt;
                }
            }.less);
            change = .{ .replacement = .{ .fields = rows.items, .references = references.items, .ttl = ttl_directive } };
        } else {
            var edits: std.ArrayList(effects.FieldEdit) = .empty;
            for (rows.items) |row| try edits.append(scratch, .{ .set = row });
            if (root.object.get("clear")) |clear| {
                if (clear != .array) return error.InvalidClear;
                for (clear.array.items) |value| {
                    const id = try self.fieldValueId(value);
                    try edits.append(scratch, .{ .clear = self.native.borrow().field(id).name });
                }
            }
            if (root.object.get("inc")) |inc_val| {
                if (inc_val != .object) return error.InvalidPatchIncrement;
                var inc_it = inc_val.object.iterator();
                while (inc_it.next()) |entry| {
                    const fid = try self.fieldId(entry.key_ptr.*);
                    const def = self.native.borrow().field(fid);
                    const delta = try parsePatchIncrementDelta(scratch, def, entry.value_ptr.*);
                    try edits.append(scratch, .{ .inc = .{
                        .name = def.name,
                        .type_tag = def.type.name(),
                        .delta = delta,
                    } });
                    native_needed = true;
                }
            }
            std.mem.sort(effects.FieldEdit, edits.items, {}, struct {
                fn less(_: void, l: effects.FieldEdit, r: effects.FieldEdit) bool {
                    return std.mem.order(u8, editName(l), editName(r)) == .lt;
                }
            }.less);
            for (edits.items, 0..) |edit, i| {
                const name = editName(edit);
                if (i != 0 and std.mem.eql(u8, name, editName(edits.items[i - 1]))) return error.ConflictingFieldEdits;
                if (!self.native.borrow().field(try self.fieldId(name)).canUpdateColumn()) native_needed = true;
            }
            var refs: std.ArrayList(effects.ReferenceEdit) = .empty;
            if (root.object.get("reference_edits")) |references| {
                if (references != .array) return error.InvalidReferences;
                for (references.array.items) |value| {
                    if (value != .object or value.object.count() != 3) return error.InvalidReferences;
                    const field = value.object.get("field") orelse return error.InvalidReferences;
                    const present = value.object.get("present") orelse return error.InvalidReferences;
                    if ((field != .string and field != .binary) or present != .bool) return error.InvalidReferences;
                    const definition = try self.relation(try field.text(scratch));
                    try refs.append(scratch, .{ .field = definition.name, .target = try referenceTarget(scratch, definition, value.object.get("target") orelse return error.InvalidReferences), .present = present.bool });
                }
            }
            std.mem.sort(effects.ReferenceEdit, refs.items, {}, struct {
                fn less(_: void, l: effects.ReferenceEdit, r: effects.ReferenceEdit) bool {
                    const order = std.mem.order(u8, l.field, r.field);
                    return order == .lt or (order == .eq and effects.identity.order(l.target, r.target) == .lt);
                }
            }.less);
            for (refs.items, 0..) |ref, i| if (i != 0 and std.mem.eql(u8, refs.items[i - 1].field, ref.field) and effects.identity.order(refs.items[i - 1].target, ref.target) == .eq) return error.ConflictingReferenceEdits;
            change = .{ .patch = .{ .fields = edits.items, .references = refs.items, .ttl = ttl_directive } };
        }
        if (native_needed and (header.operation == .put or before_present)) {
            try self.validateNativeInput(a, validated_fields.items, header.key, header.operation == .put, native_bytes);
        }
        return .{ .schema = lease, .arena = arena, .change = change, .body = owned_body };
    }
    fn validateNativeInput(self: *Schema, a: A, fields: []const Field, key: effects.identity.EntityKey, is_put: bool, native_bytes: usize) !void {
        var input_bytes: usize = if (is_put) key.kind.len + key.key.len else 0;
        for (fields) |f| {
            input_bytes = std.math.add(usize, input_bytes, f.value.inputBytes()) catch return error.NativePlanTooLarge;
        }
        try core_execution.charge(1 +| input_bytes);
        if (input_bytes > native_bytes) return error.NativePlanTooLarge;
        var work = std.heap.ArenaAllocator.init(a);
        defer work.deinit();
        const scratch = work.allocator();
        var doc_fields: std.ArrayList(Field) = .empty;
        try doc_fields.ensureTotalCapacity(scratch, fields.len + if (is_put) @as(usize, 2) else 0);
        doc_fields.appendSliceAssumeCapacity(fields);
        if (is_put) {
            doc_fields.appendAssumeCapacity(.{ .field = self.kind_field, .value = .{ .string = key.kind } });
            doc_fields.appendAssumeCapacity(.{ .field = self.key_field, .value = .{ .binary = key.key } });
        }
        const core_schema = self.native.borrow();
        try self.validateCoreFields(scratch, core_schema, doc_fields.items, false);
    }
    fn validateCoreFields(self: *Schema, scratch: A, core_schema: *const model.Schema, doc_fields: []const Field, force_full_validate: bool) !void {
        var core_prepared = try CorePrepared.fromAnalyzed(scratch, core_schema, .{ .fields = doc_fields });
        defer core_prepared.deinit();
        var needs_full_term_validate = force_full_validate;
        for (doc_fields) |f| {
            if (f.field >= self.user_fields) continue;
            const def = core_schema.field(f.field);
            if (def.indexed and (def.type == .text or def.type == .string)) {
                const text = switch (f.value) {
                    .string => |s| s,
                    else => continue,
                };
                if (text.len > core_terms.max_term_len) {
                    if (def.type == .string) return error.TermTooLong;
                    if (def.analysis_chain == null and def.stop_words.len == 0 and std.mem.eql(u8, def.analyzer, "whitespace")) {
                        if (!core_analysis.DirectWhitespaceStream.termsFit(text, core_terms.max_term_len)) return error.TermTooLong;
                    } else {
                        needs_full_term_validate = true;
                    }
                }
            }
        }
        if (needs_full_term_validate) {
            try CorePrepared.validate(scratch, core_schema, document.Document{ .fields = doc_fields });
        }
    }
    /// Validate one field's canonical stored default values (e.g. schema evolution
    /// `missing.value`) against the full Core + vector + analyzer contract (`ZS-357`).
    pub fn validateStoredFieldValues(self: *Schema, a: A, fid: u16, stored_values: []const []const u8) !void {
        if (fid >= self.user_fields) return error.UnknownField;
        const core_schema = self.native.borrow();
        const def = core_schema.field(fid);
        if (!def.multi_valued and stored_values.len != 1) return error.InvalidSchemaTransform;
        if (stored_values.len == 0) return;
        var work = std.heap.ArenaAllocator.init(a);
        defer work.deinit();
        const scratch = work.allocator();
        const doc_fields = try scratch.alloc(Field, stored_values.len);
        for (stored_values, doc_fields) |bytes, *dst| {
            dst.* = .{ .field = fid, .value = try FieldValue.fromStored(scratch, def, bytes) };
        }
        try self.validateCoreFields(scratch, core_schema, doc_fields, true);
    }
    /// Validate a complete canonical entity's transformed field rows against Core,
    /// vector storage quantization, and analyzer term-length contracts (`ZS-357`).
    pub fn validateCanonicalRows(self: *Schema, scratch: A, key: effects.identity.EntityKey, rows: []const effects.FieldRow) !document.Document {
        const doc = try self.documentFromRows(scratch, key, rows);
        try self.validateCoreFields(scratch, self.native.borrow(), doc.fields, false);
        return doc;
    }
    /// Build a typed Core document from schema-validated stored rows inside `scratch`.
    pub fn documentFromRows(self: *Schema, scratch: A, key: effects.identity.EntityKey, rows: []const effects.FieldRow) !document.Document {
        var fields: std.ArrayList(Field) = .empty;
        for (rows) |row| {
            const fid = try self.fieldId(row.name);
            const def = self.native.borrow().field(fid);
            for (row.values) |bytes| try fields.append(scratch, .{ .field = fid, .value = try FieldValue.fromStored(scratch, def, bytes) });
        }
        try fields.append(scratch, .{ .field = self.kind_field, .value = .{ .string = key.kind } });
        try fields.append(scratch, .{ .field = self.key_field, .value = .{ .binary = key.key } });
        return .{ .fields = fields.items };
    }
};
fn rowLess(_: void, l: effects.FieldRow, r: effects.FieldRow) bool {
    return std.mem.order(u8, l.name, r.name) == .lt;
}
fn keyLess(_: void, l: effects.identity.EntityKey, r: effects.identity.EntityKey) bool {
    return effects.identity.order(l, r) == .lt;
}
fn editName(edit: effects.FieldEdit) []const u8 {
    return switch (edit) {
        .set => |row| row.name,
        .clear => |name| name,
        .inc => |inc| inc.name,
    };
}

fn decimalToF64(a: A, d: values.Decimal) !f64 {
    try d.validate();
    var buf: [96]u8 = undefined;
    var heap_text: ?[]u8 = null;
    defer if (heap_text) |h| a.free(h);
    const text = std.fmt.bufPrint(&buf, "{s}{s}e{s}", .{ if (d.negative) "-" else "", d.coefficient, d.exponent }) catch |err| switch (err) {
        error.NoSpaceLeft => blk: {
            heap_text = try std.fmt.allocPrint(a, "{s}{s}e{s}", .{ if (d.negative) "-" else "", d.coefficient, d.exponent });
            break :blk heap_text.?;
        },
    };
    const f = std.fmt.parseFloat(f64, text) catch return error.InvalidPatchIncrement;
    if (!std.math.isFinite(f)) return error.InvalidPatchIncrement;
    return f;
}

fn parsePatchIncrementDelta(a: A, def: model.FieldDef, value: Value) !effects.NumericDelta {
    if (def.multi_valued) return error.InvalidPatchIncrement;
    if (value != .decimal) return error.InvalidPatchIncrement;
    const d = value.decimal;
    return switch (def.type) {
        .i64 => blk: {
            const bytes = d.integerBytes(a, std.fmt.count("{d}", .{std.math.maxInt(u64)}) + 1) catch return error.InvalidPatchIncrement;
            const parsed = std.fmt.parseInt(i64, bytes, 10) catch return error.InvalidPatchIncrement;
            break :blk .{ .i64 = parsed };
        },
        .u64 => blk: {
            const bytes = d.integerBytes(a, std.fmt.count("{d}", .{std.math.maxInt(u64)}) + 1) catch return error.InvalidPatchIncrement;
            if (bytes.len != 0 and bytes[0] == '-') {
                const mag = std.fmt.parseInt(u64, bytes[1..], 10) catch return error.InvalidPatchIncrement;
                if (mag == 0) break :blk .{ .u64_add = 0 };
                break :blk .{ .u64_sub = mag };
            }
            const mag = std.fmt.parseInt(u64, bytes, 10) catch return error.InvalidPatchIncrement;
            break :blk .{ .u64_add = mag };
        },
        .f64 => .{ .f64 = try decimalToF64(a, d) },
        .f32 => blk: {
            const v64 = try decimalToF64(a, d);
            if (@abs(v64) > std.math.floatMax(f32)) return error.InvalidPatchIncrement;
            const v32: f32 = @floatCast(v64);
            if (!std.math.isFinite(v32)) return error.InvalidPatchIncrement;
            break :blk .{ .f32 = v32 };
        },
        else => error.InvalidPatchIncrement,
    };
}
fn referenceTarget(a: A, reference: Reference, value: Value) !effects.identity.EntityKey {
    if (value != .object or value.object.count() != 2) return error.InvalidTarget;
    const kind = value.object.get("kind") orelse return error.InvalidTarget;
    const key = value.object.get("key") orelse return error.InvalidTarget;
    if ((kind != .string and kind != .binary) or (key != .string and key != .binary)) return error.InvalidTarget;
    // Entity identities are opaque wire bytes. Value.text renders binary as
    // Base64 for textual fields, which would reference a different entity.
    const kind_bytes = if (kind == .binary) kind.binary else try kind.text(a);
    const key_bytes = if (key == .binary) key.binary else try key.text(a);
    if (kind_bytes.len == 0 or key_bytes.len == 0) return error.InvalidTarget;
    if (reference.target_kind) |expected| if (!std.mem.eql(u8, expected, kind_bytes)) return error.WrongTargetKind;
    return .{ .kind = kind_bytes, .key = key_bytes };
}
fn stored(a: A, def: model.FieldDef, value: Value) ![]const u8 {
    if (def.type == .u64 or def.type == .i64) {
        if (value != .decimal) return error.FieldTypeMismatch;
        return value.decimal.integerBytes(a, std.fmt.count("{d}", .{std.math.maxInt(u64)}));
    }
    if (def.type == .boolean and value != .bool) return error.FieldTypeMismatch;
    if (def.type == .binary) {
        if (value == .binary) return value.binary;
        if (value != .string) return error.InvalidBinary;
        const decoder = std.base64.standard.Decoder;
        const dec_len = decoder.calcSizeForSlice(value.string) catch return error.InvalidBinary;
        const out = try a.alloc(u8, dec_len);
        decoder.decode(out, value.string) catch return error.InvalidBinary;
        return out;
    }
    if (def.type == .text or def.type == .string or def.type == .date or def.type == .ip) {
        if (value == .binary) {
            const out = try a.alloc(u8, std.base64.standard.Encoder.calcSize(value.binary.len));
            return std.base64.standard.Encoder.encode(out, value.binary);
        }
        if (value != .string) return error.FieldTypeMismatch;
        return value.string;
    }
    if (def.type != .json and value == .null) return error.FieldTypeMismatch;
    if (def.type == .vector and def.vector_kind == .dense) {
        return encodeDenseVectorStored(a, def, value);
    }
    return @import("../../protocol/client/json.zig").stringify(a, &value);
}

fn decimalToF32(a: A, d: values.Decimal) !f32 {
    try d.validate();
    var buf: [96]u8 = undefined;
    var heap_text: ?[]u8 = null;
    defer if (heap_text) |h| a.free(h);
    const text = std.fmt.bufPrint(&buf, "{s}{s}e{s}", .{ if (d.negative) "-" else "", d.coefficient, d.exponent }) catch |err| switch (err) {
        error.NoSpaceLeft => blk: {
            heap_text = try std.fmt.allocPrint(a, "{s}{s}e{s}", .{ if (d.negative) "-" else "", d.coefficient, d.exponent });
            break :blk heap_text.?;
        },
    };
    const f = std.fmt.parseFloat(f32, text) catch return error.InvalidVector;
    if (!std.math.isFinite(f)) return error.InvalidVector;
    return f;
}

fn encodeDenseVectorStored(a: A, def: model.FieldDef, value: Value) ![]const u8 {
    const dims: usize = def.dimensions;
    if (dims == 0 or dims > 4096) return error.InvalidVector;
    switch (value) {
        .packed_numbers => |p| {
            p.validate() catch return error.InvalidVector;
            if (p.count != dims) return error.InvalidVector;
            const out = try a.alloc(u8, document.packed_dense_f32_magic.len + dims * 4);
            errdefer a.free(out);
            @memcpy(out[0..document.packed_dense_f32_magic.len], &document.packed_dense_f32_magic);
            const dst = out[document.packed_dense_f32_magic.len..];
            switch (p.element) {
                .f32 => @memcpy(dst, p.bytes),
                .f64 => {
                    for (0..dims) |i| {
                        const dval: f64 = @bitCast(std.mem.readInt(u64, p.bytes[i * 8 ..][0..8], .little));
                        const fval: f32 = @floatCast(dval);
                        if (!std.math.isFinite(fval)) return error.InvalidVector;
                        std.mem.writeInt(u32, dst[i * 4 ..][0..4], @bitCast(fval), .little);
                    }
                },
                .i64 => {
                    for (0..dims) |i| {
                        const ival = std.mem.readInt(i64, p.bytes[i * 8 ..][0..8], .little);
                        const fval: f32 = @floatFromInt(ival);
                        std.mem.writeInt(u32, dst[i * 4 ..][0..4], @bitCast(fval), .little);
                    }
                },
                .u64 => {
                    for (0..dims) |i| {
                        const uval = std.mem.readInt(u64, p.bytes[i * 8 ..][0..8], .little);
                        const fval: f32 = @floatFromInt(uval);
                        std.mem.writeInt(u32, dst[i * 4 ..][0..4], @bitCast(fval), .little);
                    }
                },
            }
            return out;
        },
        .array => |list| {
            if (list.items.len != dims) return error.InvalidVector;
            const out = try a.alloc(u8, document.packed_dense_f32_magic.len + dims * 4);
            errdefer a.free(out);
            @memcpy(out[0..document.packed_dense_f32_magic.len], &document.packed_dense_f32_magic);
            const dst = out[document.packed_dense_f32_magic.len..];
            for (list.items, 0..) |item, i| {
                if (item != .decimal) return error.InvalidVector;
                const fval = try decimalToF32(a, item.decimal);
                std.mem.writeInt(u32, dst[i * 4 ..][0..4], @bitCast(fval), .little);
            }
            return out;
        },
        else => return error.InvalidVector,
    }
}

fn parseNonZeroTtlU64(a: A, val: Value) !u64 {
    if (val != .decimal or val.decimal.negative) return error.InvalidTtl;
    const digits = val.decimal.integerBytes(a, std.fmt.count("{d}", .{std.math.maxInt(u64)})) catch return error.InvalidTtl;
    const ms = std.fmt.parseInt(u64, digits, 10) catch return error.InvalidTtl;
    if (ms == 0) return error.InvalidTtl;
    return ms;
}

fn parseTtlDirective(a: A, obj: values.Object) !effects.TtlDirective {
    const has_ttl = obj.get("ttl_ms");
    const has_exp = obj.get("expires_at_ms");
    if (has_ttl != null and has_exp != null) return error.ConflictingTtl;
    if (has_ttl) |v| {
        if (v == .null) return .never;
        return .{ .ttl_ms = try parseNonZeroTtlU64(a, v) };
    }
    if (has_exp) |v| {
        if (v == .null) return .never;
        return .{ .expires_at_ms = try parseNonZeroTtlU64(a, v) };
    }
    return .inherit;
}
