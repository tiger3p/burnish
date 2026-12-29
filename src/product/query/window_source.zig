//! Candidate-window branch hit and result types shared between
//! `hlc_query_window.zig` and `window_merge.zig`.
pub const Hit = struct { unit: u32, ordinal: u64, key: []const u8, score: f32 };
pub const BranchResult = struct {
    hits: []const Hit,
    ann_segments: u64 = 0,
    exact_segments: u64 = 0,
    visited_nodes: u64 = 0,
    fallback_segments: u64 = 0,
    distance_evaluations: u64 = 0,
};
