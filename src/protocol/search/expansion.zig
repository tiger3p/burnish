//! Logical dictionary selection. The limit is an explicit query semantic:
//! top-term rewrites select that many terms; complete rewrites fail above it.
pub const Kind = enum(u8) { prefix = 1, wildcard = 2, fuzzy = 3, range = 4, regex = 5, fuzzy_prefix = 6 };
pub const Rewrite = enum(u8) { constant_score = 1, scoring_boolean = 2, top_terms_scoring = 3, top_terms_blended = 4, top_terms_boost = 5 };
pub const Query = struct {
    field: []const u8,
    kind: Kind,
    limit: u32,
    text: []const u8 = "",
    upper: []const u8 = "",
    json_path: ?[]const []const u8 = null,
    include_lower: bool = true,
    include_upper: bool = true,
    max_edits: u8 = 2,
    transpositions: bool = true,
    prefix_length: u32 = 0,
    lower_unbounded: bool = false,
    upper_unbounded: bool = false,
    rewrite: Rewrite = .constant_score,
    regex_flags: u8 = 63,
    ascii_case_insensitive: bool = false,
    named: []const struct { name: []const u8, expression: []const u8 } = &.{},
    /// When `true`, regex lowering binds the target field's structured normalization
    /// chain/provider from the schema (used by `query_string` `/regex/` lowering).
    field_normalized: bool = false,
};
