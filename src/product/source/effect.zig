//! Canonical source-mutation value types shared across schema validation,
//! shard codecs, relation indexing, and source inspection.
pub const identity = @import("identity.zig");

pub const FieldRow = struct {
    name: []const u8,
    type_tag: []const u8,
    values: []const []const u8,
};

pub const ReferenceRow = struct {
    name: []const u8,
    targets: []const identity.EntityKey,
};

pub const NumericDelta = union(enum) {
    i64: i64,
    u64_add: u64,
    u64_sub: u64,
    f64: f64,
    f32: f32,
};

pub const FieldIncrement = struct {
    name: []const u8,
    type_tag: []const u8,
    delta: NumericDelta,
};

pub const FieldEdit = union(enum) {
    set: FieldRow,
    clear: []const u8,
    inc: FieldIncrement,
};
pub const ReferenceEdit = struct { field: []const u8, target: identity.EntityKey, present: bool };

pub const TtlDirective = union(enum) {
    /// Inherit: on PUT, apply `Schema.default_ttl_ms` (`0` = never expire);
    /// on PATCH, preserve the existing entity's `expires_at_ms` unchanged.
    inherit,
    /// Explicitly never expire (`expires_at_ms = 0`), overriding `Schema.default_ttl_ms`
    /// on PUT or clearing an existing deadline on PATCH.
    never,
    /// Explicit absolute HLC physical-millisecond deadline (`> 0`).
    expires_at_ms: u64,
    /// Relative duration in milliseconds (`> 0`), resolved to `commit_ms +| ttl_ms`
    /// deterministically at Shard-Raft apply time (`hlc.physicalMs(hlc_ts)`).
    ttl_ms: u64,
};

pub const Document = struct { fields: []const FieldRow, references: []const ReferenceRow, ttl: TtlDirective = .inherit };
pub const Patch = struct { fields: []const FieldEdit, references: []const ReferenceEdit, ttl: TtlDirective = .inherit };
pub const Change = union(enum) { replacement: Document, patch: Patch, delete };
