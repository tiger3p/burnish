//! Logical model inputs. Runtime code and native addresses never cross the wire.
const std = @import("std");
const values = @import("values.zig");
pub const Feature = union(enum(u8)) {
    value: values.Binding = 1,
    stored: []const u8 = 2,
    current_text: []const u8 = 3,
    vector: []const u8 = 4,
    projected_text: values.Field = 5,
};
pub const Value = union(enum(u8)) { scalar: ?values.Scalar = 1, text: []const []const u8 = 2, vector: ?@import("vector.zig").Input = 3 };
pub const Stage = struct { name: []const u8, version: u64, context: []const u8 = &.{}, features: []const Feature, keep: u32 };
pub const Row = struct { kind: []const u8, key: []const u8, values: []const Value };
pub fn validate(stages: []const Stage) !void {
    for (stages) |stage| {
        if (stage.keep == 0) return error.InvalidSearchRequest;
        try name(stage.name);
        for (stage.features) |feature| switch (feature) {
            .value => {},
            .projected_text => |field| {
                try name(field.name);
                if (field.kind != .string or (field.json == null and field.spatial == null) or (field.json != null and field.spatial != null) or field.selector != null) return error.InvalidValuePlan;
                if (field.json) |j| if (j.type != .string or !j.isValid()) return error.InvalidValuePlan;
                if (field.spatial) |sp| if (!sp.isValid()) return error.InvalidValuePlan;
            },
            inline else => |field| try name(field),
        };
    }
}
fn name(v: []const u8) !void {
    if (v.len == 0 or !std.unicode.utf8ValidateSlice(v)) return error.InvalidSearchRequest;
}
