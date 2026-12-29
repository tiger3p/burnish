//! Runtime code bindings are supplied by the embedding application, separately
//! from serializable deployment/resource policy. No function pointer is decoded.
pub const Bindings = struct {
    models: []const @import("model_registry.zig").Entry = &.{},
    similarities: []const @import("similarity.zig").Entry = &.{},
};

pub const Model = @import("model_registry.zig").Entry;
pub const ModelRow = @import("model_registry.zig").Row;
pub const ModelControl = @import("model_registry.zig").Control;
pub const ModelValue = @import("../../protocol/search/model.zig").Value;
pub const Similarity = @import("similarity.zig").Entry;
pub const SimilarityInputs = @import("wimble_kernel").query.score.similarity.Inputs;
