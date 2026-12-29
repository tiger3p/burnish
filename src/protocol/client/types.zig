//! Public identities and operation DTOs have no dependency on server owners.
const std = @import("std");
pub const EntityKey = struct { kind: []const u8, key: []const u8 };
pub const Operation = enum(u8) { put = 1, patch = 2, delete = 3 };
pub const Existence = enum(u8) { any = 0, missing = 1, present = 2 };
pub const MutationHeader = struct {
    domain: [16]u8,
    operation: Operation,
    key: EntityKey,
    existence: Existence = .any,
    incarnation: ?[32]u8 = null,
    revision: ?[32]u8 = null,
    schema_constraint: ?[32]u8 = null,
};
pub const WriteVersion = struct {
    domain: [16]u8,
    sequence: u64,
    pub fn encode(self: WriteVersion) [24]u8 {
        var bytes: [24]u8 = undefined;
        @memcpy(bytes[0..16], &self.domain);
        std.mem.writeInt(u64, bytes[16..24], self.sequence, .little);
        return bytes;
    }
    pub fn decode(bytes: []const u8, expected_domain: [16]u8) !WriteVersion {
        if (bytes.len != 24 or !std.mem.eql(u8, bytes[0..16], &expected_domain)) return error.InvalidWriteVersion;
        return .{ .domain = expected_domain, .sequence = std.mem.readInt(u64, bytes[16..24], .little) };
    }
};
pub const Method = enum(u16) {
    mutate = 1,
    lookup_request = 2,
    search = 3,
    next_page = 4,
    close_page = 5,
    begin_ingest = 6,
    append_ingest = 7,
    seal_ingest = 8,
    get_ingest = 9,
    cancel_ingest = 10,
    get_routes = 11,
    begin_schema = 12,
    get_schema = 13,
    cancel_schema = 14,
    begin_membership = 15,
    get_membership = 16,
    begin_layout = 17,
    get_layout = 18,
    cancel_layout = 19,
    begin_owner = 20,
    get_owner = 21,
    get_entity = 22,
    begin_backup = 23,
    get_backup = 24,
    verify_backup = 25,
    begin_restore = 26,
    get_restore = 27,
    begin_delete_by_query = 28,
    begin_update_by_query = 29,
    get_by_query = 30,
    cancel_by_query = 31,
    rotate_encryption_key = 32,
    create_collection = 33,
    list_collections = 34,
    get_collection = 35,
    update_collection_schema = 36,
    drop_collection = 37,
    analyze_text = 38,
    iam_authenticate = 39,
    iam_whoami = 40,
    iam_list_roles = 41,
    iam_put_role = 42,
    iam_delete_role = 43,
    iam_list_users = 44,
    iam_put_user = 45,
    iam_delete_user = 46,
    iam_list_api_keys = 47,
    iam_create_api_key = 48,
    iam_revoke_api_key = 49,
    admin_cluster_overview = 50,
    admin_list_jobs = 51,
    admin_list_backups = 52,
    admin_read_logs = 53,
    pub fn isAdminObs(self: Method) bool {
        return switch (self) {
            .admin_cluster_overview,
            .admin_list_jobs,
            .admin_list_backups,
            .admin_read_logs,
            => true,
            else => false,
        };
    }
    pub fn isIam(self: Method) bool {
        return switch (self) {
            .iam_authenticate,
            .iam_whoami,
            .iam_list_roles,
            .iam_put_role,
            .iam_delete_role,
            .iam_list_users,
            .iam_put_user,
            .iam_delete_user,
            .iam_list_api_keys,
            .iam_create_api_key,
            .iam_revoke_api_key,
            => true,
            else => false,
        };
    }
    pub fn isCollection(self: Method) bool {
        return switch (self) {
            .create_collection, .list_collections, .get_collection, .update_collection_schema, .drop_collection, .analyze_text => true,
            else => false,
        };
    }
    pub fn isByQuery(self: Method) bool {
        return switch (self) {
            .begin_delete_by_query, .begin_update_by_query, .get_by_query, .cancel_by_query => true,
            else => false,
        };
    }
    pub fn isLifecycle(self: Method) bool {
        return self.isByQuery() or self == .rotate_encryption_key;
    }
    pub fn isBackup(self: Method) bool {
        return switch (self) {
            .begin_backup, .get_backup, .verify_backup, .begin_restore, .get_restore => true,
            else => false,
        };
    }
    pub fn isOwner(self: Method) bool {
        return self == .begin_owner or self == .get_owner;
    }
    pub fn isLayout(self: Method) bool {
        return self == .begin_layout or self == .get_layout or self == .cancel_layout;
    }
    pub fn isMembership(self: Method) bool {
        return self == .begin_membership or self == .get_membership;
    }
    pub fn isSchema(self: Method) bool {
        return self == .begin_schema or self == .get_schema or self == .cancel_schema;
    }
    pub fn isIngest(self: Method) bool {
        return switch (self) {
            .begin_ingest, .append_ingest, .seal_ingest, .get_ingest, .cancel_ingest => true,
            else => false,
        };
    }
    pub fn hasResultBody(self: Method) bool {
        return self == .search or self == .next_page or self == .get_routes or self == .get_entity or self.isIngest() or self.isSchema() or self.isMembership() or self.isLayout() or self.isOwner() or self.isBackup() or self.isLifecycle() or self.isCollection() or self.isIam() or self.isAdminObs();
    }
    pub fn mayChange(self: Method) bool {
        return self == .begin_owner or self == .begin_backup or self == .begin_restore or self == .rotate_encryption_key or self == .create_collection or self == .update_collection_schema or self == .drop_collection or self == .iam_put_role or self == .iam_delete_role or self == .iam_put_user or self == .iam_delete_user or self == .iam_create_api_key or self == .iam_revoke_api_key or (self.isByQuery() and self != .get_by_query) or (self.isLayout() and self != .get_layout) or self == .begin_membership or self == .mutate or (self.isSchema() and self != .get_schema) or (self.isIngest() and self != .get_ingest);
    }
};
pub const Status = enum(u16) { applied = 1, rejected = 2, observed = 3, not_accepted = 4, observation_failed = 5 };
pub const Code = enum(u16) {
    ok = 0,
    invalid_input = 1,
    unauthorized = 2,
    forbidden = 3,
    unsupported_capability = 4,
    identity_conflict = 5,
    condition_failed = 6,
    input_too_large = 7,
    resource_exhausted = 8,
    deadline_exceeded = 9,
    cancelled = 10,
    unavailable = 11,
    stale_page = 12,
    wrong_domain = 13,
    moved = 14,
    internal_failure = 15,
};
pub const Mode = union(enum) { nrt, fresh, at_least: WriteVersion };
pub const search_query = @import("../search/query.zig");
pub const Query = @import("../search/query.zig").Query;
pub const QueryPlan = @import("../search/query.zig").Plan;
pub const QueryNode = @import("../search/query.zig").Node;
pub const search_values = @import("../search/values.zig");
pub const ExactVector = @import("../search/vector.zig").Exact;
pub const search_relations = @import("../search/relations.zig");
pub const PageOptions = struct { lifetime_ns: u64 };
pub const PageResult = struct { cursor: []const u8, sequence: u64 };
pub const PageRequest = struct { cursor: []const u8, sequence: u64, size: u64 };
pub const CandidateWindow = @import("../search/window.zig").Plan;
pub const search_models = @import("../search/model.zig");
pub const search_inspect = @import("../search/inspect.zig");
pub const search_include = @import("../search/include.zig");
pub const search_agg_tree = @import("../search/agg_tree.zig");
pub const search_nested_hits = @import("../search/nested_hits.zig");
pub const search_retrieve_ext = @import("../search/retrieve_ext.zig");
pub const SourceFilter = search_inspect.SourceFilter;
pub const HighlightPlan = search_inspect.HighlightPlan;
pub const HighlightPassage = search_inspect.HighlightPassage;
pub const FieldHighlight = search_inspect.FieldHighlight;
pub const ExplainRelation = search_inspect.ExplainRelation;
pub const ExplainNode = search_inspect.ExplainNode;
pub const ExplainTree = search_inspect.ExplainTree;
pub const max_offset_window: u64 = 10_000;
pub const max_response_names: usize = 256;

pub fn validateNameList(names: []const []const u8, err_val: anyerror) !void {
    if (names.len > max_response_names) return err_val;
    for (names, 0..) |nm, i| {
        if (nm.len == 0 or nm.len > 256 or !std.unicode.utf8ValidateSlice(nm)) return err_val;
        for (names[0..i]) |prev| if (std.mem.eql(u8, prev, nm)) return err_val;
    }
}

pub const Search = struct {
    window: ?CandidateWindow = null,
    page: ?PageOptions = null,
    relations: search_relations.Plan = .{},
    vector: ?ExactVector = null,
    analytics: search_values.Plan = .{},
    kinds: ?[]const []const u8 = null,
    query: Query,
    mode: Mode = .nrt,
    limit: u64,
    source: ?SourceFilter = null,
    highlight: ?HighlightPlan = null,
    explain: bool = false,
    exact_count: bool = true,
    min_score: ?f32 = null,
    offset: u32 = 0,
    include: []const search_include.Spec = &.{},
    agg_tree: []const search_agg_tree.Request = &.{},
    inner_hits: []const search_nested_hits.Spec = &.{},
    retrieve_ext: search_retrieve_ext.Plan = .{},
    select_names: []const []const u8 = &.{},
    agg_names: []const []const u8 = &.{},

    /// Canonical single-SSOT external `Search` request validator shared across
    /// `methods.writeSearch`, `methods.readSearch`, `sdk.SearchBuilder`, and `hlc_query`.
    /// When `scratch` is provided, also runs DFS relation condition scope validation.
    pub fn validate(self: Search, scratch: ?std.mem.Allocator) !void {
        if (self.vector != null and self.window != null) return error.InvalidSearchRequest;
        if (self.kinds) |ks| {
            if (ks.len == 0) return error.InvalidSearchRequest;
            for (ks) |k| {
                if (k.len == 0 or !std.unicode.utf8ValidateSlice(k)) return error.InvalidSearchRequest;
            }
        }
        try search_query.validateQuery(self.query);
        try search_query.rejectExternalNodes(self.query, true);
        if (self.vector) |v| try v.validate();
        if (!self.relations.empty()) {
            if (scratch) |a| {
                try self.relations.validate(a);
            } else {
                try self.relations.validateStages();
            }
        }
        try self.relations.validateQueryRelationRefs(scratch, self.query);
        try self.analytics.validate();
        try self.analytics.validateSlots(self.relations.slots.len);
        if (self.window) |win| {
            try win.validate();
            for (win.branches) |br| {
                if (br.source == .lexical) {
                    try search_query.rejectExternalPlanNodes(br.source.lexical, true);
                    try self.relations.validatePlanRelationRefs(scratch, br.source.lexical);
                }
            }
            for (win.rerank) |st| {
                for (st.features) |f| {
                    if (f == .value) switch (f.value) {
                        .field => |idx| if (idx >= self.analytics.fields.len) return error.InvalidValuePlan,
                        .computed => |idx| if (idx >= self.analytics.expressions.len) return error.InvalidValuePlan,
                        .slot => |idx| if (idx >= self.relations.slots.len) return error.InvalidValuePlan,
                    };
                }
            }
        }
        if (self.page) |p| {
            if (p.lifetime_ns == 0 or self.limit == 0) return error.InvalidSearchRequest;
        }
        if (self.source) |sf| try sf.validate();
        if (self.highlight) |hl| try hl.validate();
        if (self.min_score) |ms| if (!std.math.isFinite(ms)) return error.InvalidSearchRequest;
        if (self.offset != 0) {
            if (self.page != null) return error.InvalidSearchRequest;
            const end = std.math.add(u64, self.offset, self.limit) catch return error.InvalidSearchRequest;
            if (end > max_offset_window) return error.InvalidSearchRequest;
        }
        if (self.include.len != 0) try search_include.validateSpecs(self.include);
        if (self.agg_tree.len != 0) try search_agg_tree.validateRequests(self.agg_tree);
        if (self.inner_hits.len != 0) try search_nested_hits.validateSpecs(self.inner_hits);
        if (!self.retrieve_ext.empty()) {
            const bc: ?usize = if (self.window) |win| win.branches.len else if (self.vector != null) 1 else return error.InvalidSearchRequest;
            if (self.retrieve_ext.mmr != null and self.analytics.collapse != null) return error.InvalidSearchRequest;
            try search_retrieve_ext.validate(self.retrieve_ext, bc);
        }
        if (self.select_names.len != 0 or self.agg_names.len != 0) {
            try validateNameList(self.select_names, error.InvalidSearchRequest);
            try validateNameList(self.agg_names, error.InvalidSearchRequest);
            if (self.select_names.len != 0 and self.select_names.len != self.analytics.projection.len) return error.InvalidSearchRequest;
            if (self.agg_names.len != 0 and self.agg_names.len != self.analytics.aggregates.len) return error.InvalidSearchRequest;
            for (self.agg_names) |an| {
                for (self.agg_tree) |at| if (std.mem.eql(u8, an, at.name)) return error.InvalidSearchRequest;
            }
        }
    }
};
pub const Hit = struct {
    kind: []const u8,
    key: []const u8,
    score: f32,
    sort: []const ?search_values.Scalar = &.{},
    values: []const ?search_values.Scalar = &.{},
    collapse_key: ?search_values.Scalar = null,
    source_json: ?[]const u8 = null,
    highlights: []const FieldHighlight = &.{},
    explanation: ?ExplainTree = null,
    links: []const search_include.AliasLinks = &.{},
    inner_hits: []const search_nested_hits.Group = &.{},
};
pub const WindowReport = struct { candidates: u64, ann_segments: u64, exact_segments: u64, fallback_segments: u64, visited_nodes: u64, distance_evaluations: u64 };
pub const SearchResult = struct {
    window: ?WindowReport = null,
    page: ?PageResult = null,
    view: u64,
    cut: u64,
    count: u64,
    count_exact: bool = true,
    hits: []const Hit,
    aggregates: []const search_values.AggregateResult = &.{},
    suggestions: []const search_values.SuggestResult = &.{},
    included: ?search_include.Table = null,
    agg_tree: []const search_agg_tree.ResultNode = &.{},
    select_names: []const []const u8 = &.{},
    agg_names: []const []const u8 = &.{},
};

pub const EntityMetadata = struct { present: bool, incarnation: [32]u8, revision: [32]u8 };
pub const GetEntity = struct {
    key: EntityKey,
    mode: Mode = .nrt,
    source: ?SourceFilter = null,
};
pub const GetEntityResult = struct {
    found: bool,
    view: u64,
    cut: u64,
    entity: EntityMetadata,
    source_json: ?[]const u8 = null,
};
pub const Rejection = enum(u8) { missing = 1, already_present = 2, incarnation_mismatch = 3, revision_mismatch = 4 };
pub const MutationResult = union(enum) { applied: struct { entity: EntityMetadata, version: WriteVersion }, rejected: Rejection };

test "ZS-390 Search.validate enforces relation_ref root scope and values json/spatial projection invariants" {
    const a = std.testing.allocator;
    const stages = [_]search_relations.Stage{
        .{ .field = "author", .target_kind = "user" },
        .{ .input = 0, .field = "org", .target_kind = "org" },
    };
    const conds = [_]search_relations.Condition{
        .{ .exists = .{ .stage = 1 } }, // child-stage condition (input == 0 != null)
        .{ .exists = .{ .stage = 0, .where = 0 } }, // valid root-scope condition
    };
    const rel_plan = search_relations.Plan{ .stages = &stages, .conditions = &conds, .root = null };

    // 1. Outer query `relation_ref(0)` targeting child stage fails with `InvalidRelationScope`.
    const bad_outer = Search{
        .limit = 10,
        .query = .{ .plan = .{ .nodes = &.{.{ .relation_ref = 0 }}, .root = 0 } },
        .relations = rel_plan,
    };
    try std.testing.expectError(error.InvalidRelationScope, bad_outer.validate(a));

    // 2. Window lexical branch `relation_ref(0)` targeting child stage fails with `InvalidRelationScope`.
    const bad_window = Search{
        .limit = 10,
        .query = .match_all,
        .relations = rel_plan,
        .window = .{
            .size = 10,
            .fusion = .none,
            .branches = &.{.{ .size = 10, .source = .{ .lexical = .{ .nodes = &.{.{ .relation_ref = 0 }}, .root = 0 } } }},
        },
    };
    try std.testing.expectError(error.InvalidRelationScope, bad_window.validate(a));

    // 3. Unreachable `relation_ref` nodes are validated consistently by both `validate(a)` and `validate(null)`.
    const bad_unreach_oob = Search{
        .limit = 10,
        .query = .{ .plan = .{ .nodes = &.{ .{ .relation_ref = 999 }, .match_all }, .root = 1 } },
        .relations = rel_plan,
    };
    try std.testing.expectError(error.InvalidRelationPlan, bad_unreach_oob.validate(null));
    try std.testing.expectError(error.InvalidRelationPlan, bad_unreach_oob.validate(a));
    const bad_unreach_scope = Search{
        .limit = 10,
        .query = .{ .plan = .{ .nodes = &.{ .{ .relation_ref = 0 }, .match_all }, .root = 1 } },
        .relations = rel_plan,
    };
    try std.testing.expectError(error.InvalidRelationScope, bad_unreach_scope.validate(a));

    // 4. Valid root-scope `relation_ref(1)` passes.
    const good_outer = Search{
        .limit = 10,
        .query = .{ .plan = .{ .nodes = &.{.{ .relation_ref = 1 }}, .root = 0 } },
        .relations = rel_plan,
    };
    try good_outer.validate(a);

    // 4. `values.Plan.validate` rejects empty JSON path, geotile > 29, and non-finite distance.
    try std.testing.expectError(error.InvalidValuePlan, (search_values.Plan{
        .fields = &.{.{ .name = "meta", .kind = .auto, .json = .{ .path = &.{}, .type = .string } }},
    }).validate());
    try std.testing.expectError(error.InvalidValuePlan, (search_values.Plan{
        .fields = &.{.{ .name = "loc", .kind = .auto, .spatial = .{ .geotile = 30 } }},
    }).validate());
    try std.testing.expectError(error.InvalidValuePlan, (search_values.Plan{
        .fields = &.{.{ .name = "loc", .kind = .auto, .spatial = .{ .distance = .{ .lat = std.math.nan(f64), .lon = 0 } } }},
    }).validate());

    // 5. ZS-396: `model.validate` enforces `JsonProjection.isValid()` and `SpatialProjection.isValid()` on `.projected_text`.
    const search_model = @import("../search/model.zig");
    try std.testing.expectError(error.InvalidValuePlan, search_model.validate(&.{.{
        .name = "reranker",
        .version = 1,
        .keep = 10,
        .features = &.{.{ .projected_text = .{ .name = "meta", .kind = .string, .json = .{ .path = &.{}, .type = .string } } }},
    }}));
    try std.testing.expectError(error.InvalidValuePlan, search_model.validate(&.{.{
        .name = "reranker",
        .version = 1,
        .keep = 10,
        .features = &.{.{ .projected_text = .{ .name = "loc", .kind = .string, .spatial = .{ .geotile = 30 } } }},
    }}));
    try std.testing.expectError(error.InvalidValuePlan, search_model.validate(&.{.{
        .name = "reranker",
        .version = 1,
        .keep = 10,
        .features = &.{.{ .projected_text = .{ .name = "loc", .kind = .string, .spatial = .{ .distance = .{ .lat = std.math.nan(f64), .lon = 0 } } } }},
    }}));
}

pub const LookupResult = union(enum) { terminal: MutationResult, unresolved };
