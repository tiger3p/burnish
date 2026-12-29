//! Unified IAM / RBAC wire DTOs, orthogonal 7-bit cluster permissions, kind-scoped
//! action rules, pattern matching, and canonical codecs (`ZS-330`).
//!
//! Pure client wire schema (`std` + sibling `protocol` modules only; zero server/core imports).
const std = @import("std");
const A = std.mem.Allocator;
const bytes = @import("bytes.zig");

pub const max_name_len: usize = 64;
pub const max_description_len: usize = 512;
pub const max_password_len: usize = 256;
pub const max_secret_len: usize = 512;
pub const max_act_as_len: usize = 128;
pub const max_roles_per_user: usize = 32;
pub const max_kind_rules: usize = 256;
pub const max_list_items: usize = 4096;

/// Orthogonal 7-bit cluster administration capabilities (`DESIGN-PLATFORM §4`)
/// plus `impersonate` for trusted gateway service accounts.
pub const ClusterPerms = struct {
    pub const cluster_monitor: u32 = 1 << 0;
    pub const schema_read: u32 = 1 << 1;
    pub const schema_manage: u32 = 1 << 2;
    pub const cluster_topology: u32 = 1 << 3;
    pub const cluster_backup: u32 = 1 << 4;
    pub const cluster_security: u32 = 1 << 5;
    pub const audit_read: u32 = 1 << 6;
    pub const impersonate: u32 = 1 << 7;

    pub const all_cluster: u32 = cluster_monitor | schema_read | schema_manage | cluster_topology | cluster_backup | cluster_security | audit_read;
    pub const all_valid: u32 = all_cluster | impersonate;

    pub const NameEntry = struct { bit: u32, name: []const u8 };
    pub const named = [_]NameEntry{
        .{ .bit = cluster_monitor, .name = "cluster.monitor" },
        .{ .bit = schema_read, .name = "schema.read" },
        .{ .bit = schema_manage, .name = "schema.manage" },
        .{ .bit = cluster_topology, .name = "cluster.topology" },
        .{ .bit = cluster_backup, .name = "cluster.backup" },
        .{ .bit = cluster_security, .name = "cluster.security" },
        .{ .bit = audit_read, .name = "audit.read" },
        .{ .bit = impersonate, .name = "cluster.impersonate" },
    };

    pub fn fromName(name: []const u8) ?u32 {
        for (named) |e| {
            if (std.mem.eql(u8, e.name, name)) return e.bit;
        }
        return null;
    }

    pub fn isValidMask(mask: u32) bool {
        return (mask & ~all_valid) == 0;
    }
};

/// Data-plane action bitmask per kind rule (`DESIGN-PLATFORM §4`).
pub const KindActions = struct {
    pub const read: u8 = 1 << 0;
    pub const write: u8 = 1 << 1;
    pub const delete: u8 = 1 << 2;
    pub const by_query: u8 = 1 << 3;
    pub const all: u8 = read | write | delete | by_query;

    pub const NameEntry = struct { bit: u8, name: []const u8 };
    pub const named = [_]NameEntry{
        .{ .bit = read, .name = "read" },
        .{ .bit = write, .name = "write" },
        .{ .bit = delete, .name = "delete" },
        .{ .bit = by_query, .name = "by_query" },
    };

    pub fn fromName(name: []const u8) ?u8 {
        for (named) |e| {
            if (std.mem.eql(u8, e.name, name)) return e.bit;
        }
        return null;
    }

    pub fn isValidMask(mask: u8) bool {
        return (mask & ~all) == 0;
    }
};

/// Principal category (preserves `.oidc_group` extensibility for future external IdP mapping).
pub const PrincipalType = enum(u8) {
    user = 1,
    api_key = 2,
    static = 3,
    oidc_group = 4,

    pub fn label(self: PrincipalType) []const u8 {
        return switch (self) {
            .user => "user",
            .api_key => "api_key",
            .static => "static",
            .oidc_group => "oidc_group",
        };
    }

    pub fn parse(s: []const u8) ?PrincipalType {
        if (std.mem.eql(u8, s, "user")) return .user;
        if (std.mem.eql(u8, s, "api_key")) return .api_key;
        if (std.mem.eql(u8, s, "static")) return .static;
        if (std.mem.eql(u8, s, "oidc_group")) return .oidc_group;
        return null;
    }
};

pub const KindRule = struct {
    pattern: []const u8,
    actions: u8,
};

pub fn validateIdentifier(name: []const u8) !void {
    if (name.len == 0 or name.len > max_name_len) return error.InvalidIamRequest;
    for (name) |c| {
        const ok = std.ascii.isAlphanumeric(c) or c == '_' or c == '-' or c == '.' or c == '@';
        if (!ok) return error.InvalidIamRequest;
    }
}

pub fn validateKindPattern(pattern: []const u8) !void {
    if (pattern.len == 0 or pattern.len > 128) return error.InvalidIamRequest;
    if (std.mem.eql(u8, pattern, "*")) return;
    if (!std.unicode.utf8ValidateSlice(pattern)) return error.InvalidIamRequest;
    const prefix = if (pattern[pattern.len - 1] == '*') pattern[0 .. pattern.len - 1] else pattern;
    if (prefix.len == 0) return error.InvalidIamRequest;
    if (prefix[0] == '_' or prefix[0] == '.') return error.InvalidIamRequest;
    for (prefix) |c| {
        if (c <= 0x20 or c == 0x7F or c == '/' or c == '\\' or c == '*' or c == '?') return error.InvalidIamRequest;
    }
}

/// Match `kind` against `"*"`, exact `"article"`, or prefix wildcard `"logs-*"`.
pub fn matchKindPattern(pattern: []const u8, kind: []const u8) bool {
    if (pattern.len == 0 or kind.len == 0) return false;
    if (std.mem.eql(u8, pattern, "*")) return true;
    if (pattern[pattern.len - 1] == '*') {
        return std.mem.startsWith(u8, kind, pattern[0 .. pattern.len - 1]);
    }
    return std.mem.eql(u8, pattern, kind);
}

/// Evaluate aggregate data-plane action bitmask granted by `rules` for `kind`.
pub fn effectiveKindActions(rules: []const KindRule, kind: []const u8) u8 {
    var mask: u8 = 0;
    for (rules) |r| {
        if (matchKindPattern(r.pattern, kind)) mask |= r.actions;
    }
    return mask;
}

/// Sound subset check proving every `(kind, action)` granted by `sub` is also
/// granted by `sup` (prevents API Key privilege escalation across wildcards/prefixes).
pub fn isKindRulesSubset(sub: []const KindRule, sup: []const KindRule) bool {
    for (sub) |sr| {
        if (sr.actions == 0) continue;
        if (sr.pattern.len == 0) return false;
        var covered: u8 = 0;
        if (std.mem.eql(u8, sr.pattern, "*")) {
            for (sup) |pr| {
                if (std.mem.eql(u8, pr.pattern, "*")) covered |= pr.actions;
            }
        } else if (sr.pattern[sr.pattern.len - 1] == '*') {
            const sub_pfx = sr.pattern[0 .. sr.pattern.len - 1];
            for (sup) |pr| {
                if (std.mem.eql(u8, pr.pattern, "*")) {
                    covered |= pr.actions;
                } else if (pr.pattern.len > 0 and pr.pattern[pr.pattern.len - 1] == '*') {
                    const sup_pfx = pr.pattern[0 .. pr.pattern.len - 1];
                    if (std.mem.startsWith(u8, sub_pfx, sup_pfx)) covered |= pr.actions;
                }
            }
        } else {
            covered = effectiveKindActions(sup, sr.pattern);
        }
        if ((sr.actions & ~covered) != 0) return false;
    }
    return true;
}

/// Validate `Open.act_as` wire identity (`"user:<id>"` or `"apikey:<id>"`).
pub fn validateActAs(act_as: []const u8) !void {
    if (act_as.len == 0 or act_as.len > max_act_as_len) return error.InvalidIamRequest;
    if (std.mem.startsWith(u8, act_as, "user:")) {
        return validateIdentifier(act_as["user:".len..]);
    }
    if (std.mem.startsWith(u8, act_as, "apikey:")) {
        return validateIdentifier(act_as["apikey:".len..]);
    }
    return error.InvalidIamRequest;
}

pub fn validateKindRules(rules: []const KindRule) !void {
    if (rules.len > max_kind_rules) return error.InvalidIamRequest;
    for (rules) |r| {
        try validateKindPattern(r.pattern);
        if (!KindActions.isValidMask(r.actions)) return error.InvalidIamRequest;
    }
}

fn writeKindRules(w: *bytes.Writer, rules: []const KindRule) !void {
    try w.int(u32, @intCast(rules.len));
    for (rules) |r| {
        try w.blob(r.pattern);
        try w.int(u8, r.actions);
    }
}

fn freeKindRules(a: A, rules: []const KindRule) void {
    for (rules) |r| if (r.pattern.len != 0) a.free(r.pattern);
    if (rules.len != 0) a.free(rules);
}

fn freeStringSlice(a: A, items: []const []const u8) void {
    for (items) |s| if (s.len != 0) a.free(s);
    if (items.len != 0) a.free(items);
}

fn readKindRulesAlloc(a: A, r: *bytes.Reader) ![]KindRule {
    const n = try r.int(u32);
    if (n > max_kind_rules or n > (r.bytes.len - r.offset) / 5) return error.InvalidIamRequest;
    if (n == 0) return &.{};
    const out = try a.alloc(KindRule, n);
    var built: usize = 0;
    errdefer {
        for (out[0..built]) |kr| a.free(kr.pattern);
        a.free(out);
    }
    for (out) |*dst| {
        const pat = try r.blob();
        const act = try r.int(u8);
        try validateKindPattern(pat);
        if (!KindActions.isValidMask(act)) return error.InvalidIamRequest;
        dst.* = .{ .pattern = try a.dupe(u8, pat), .actions = act };
        built += 1;
    }
    return out;
}

fn writeStringSlice(w: *bytes.Writer, items: []const []const u8) !void {
    try w.int(u32, @intCast(items.len));
    for (items) |s| try w.blob(s);
}

fn readStringSliceAlloc(a: A, r: *bytes.Reader, max_count: usize, check_ident: bool) ![][]const u8 {
    const n = try r.int(u32);
    if (n > max_count or n > (r.bytes.len - r.offset) / 4) return error.InvalidIamRequest;
    if (n == 0) return &.{};
    const out = try a.alloc([]const u8, n);
    var built: usize = 0;
    errdefer {
        for (out[0..built]) |s| if (s.len != 0) a.free(s);
        a.free(out);
    }
    for (out) |*dst| {
        const raw = try r.blob();
        if (check_ident) {
            try validateIdentifier(raw);
        } else if (raw.len == 0 or raw.len > max_act_as_len or !std.unicode.utf8ValidateSlice(raw)) {
            return error.InvalidIamRequest;
        }
        dst.* = try a.dupe(u8, raw);
        built += 1;
    }
    return out;
}

// ============================================================================
// Wire Request & Response DTOs
// ============================================================================

pub const DomainInput = struct {
    domain: [16]u8,

    pub fn write(self: DomainInput, w: *bytes.Writer) !void {
        try w.put(&self.domain);
    }

    pub fn read(input: []const u8, expected_domain: [16]u8) !DomainInput {
        var r = bytes.Reader{ .bytes = input };
        const dom = (try r.take(16))[0..16].*;
        try r.end();
        if (!std.mem.eql(u8, &dom, &expected_domain)) return error.WrongDomain;
        return .{ .domain = dom };
    }
};

pub const AuthKind = enum(u8) {
    password = 1,
    api_key = 2,
};

pub const AuthInput = struct {
    domain: [16]u8,
    kind: AuthKind,
    username: []const u8 = "",
    secret: []const u8,

    pub fn validate(self: AuthInput) !void {
        if (self.secret.len == 0 or self.secret.len > max_secret_len) return error.InvalidIamRequest;
        if (!std.unicode.utf8ValidateSlice(self.secret)) return error.InvalidIamRequest;
        if (self.kind == .password) {
            try validateIdentifier(self.username);
        } else if (self.username.len != 0) {
            return error.InvalidIamRequest;
        }
    }

    pub fn write(self: AuthInput, w: *bytes.Writer) !void {
        try self.validate();
        try w.put(&self.domain);
        try w.int(u8, @intFromEnum(self.kind));
        try w.blob(self.username);
        try w.blob(self.secret);
    }

    pub fn read(input: []const u8, expected_domain: [16]u8) !AuthInput {
        var r = bytes.Reader{ .bytes = input };
        const dom = (try r.take(16))[0..16].*;
        if (!std.mem.eql(u8, &dom, &expected_domain)) return error.WrongDomain;
        const kind = std.enums.fromInt(AuthKind, try r.int(u8)) orelse return error.InvalidIamRequest;
        const out = AuthInput{
            .domain = dom,
            .kind = kind,
            .username = try r.blob(),
            .secret = try r.blob(),
        };
        try r.end();
        try out.validate();
        return out;
    }
};

pub const PrincipalInfo = struct {
    principal: []const u8,
    principal_type: PrincipalType,
    roles: []const []const u8 = &.{},
    cluster_perms: u32 = 0,
    kind_rules: []const KindRule = &.{},
    expires_at_ms: u64 = 0,

    pub fn write(self: PrincipalInfo, w: *bytes.Writer) !void {
        try w.blob(self.principal);
        try w.int(u8, @intFromEnum(self.principal_type));
        try writeStringSlice(w, self.roles);
        try w.int(u32, self.cluster_perms);
        try writeKindRules(w, self.kind_rules);
        try w.int(u64, self.expires_at_ms);
    }

    pub fn deinit(self: PrincipalInfo, a: A) void {
        if (self.principal.len != 0) a.free(self.principal);
        freeStringSlice(a, self.roles);
        freeKindRules(a, self.kind_rules);
    }

    pub fn read(a: A, r: *bytes.Reader) !PrincipalInfo {
        const principal = try r.blob();
        if (principal.len == 0 or principal.len > max_act_as_len or !std.unicode.utf8ValidateSlice(principal)) {
            return error.InvalidIamResult;
        }
        const pt = std.enums.fromInt(PrincipalType, try r.int(u8)) orelse return error.InvalidIamResult;
        const roles = readStringSliceAlloc(a, r, max_roles_per_user, false) catch return error.InvalidIamResult;
        errdefer freeStringSlice(a, roles);
        const cperms = try r.int(u32);
        const krules = readKindRulesAlloc(a, r) catch return error.InvalidIamResult;
        errdefer freeKindRules(a, krules);
        const exp = try r.int(u64);
        const p_owned = try a.dupe(u8, principal);
        return .{
            .principal = p_owned,
            .principal_type = pt,
            .roles = roles,
            .cluster_perms = cperms,
            .kind_rules = krules,
            .expires_at_ms = exp,
        };
    }

    pub fn readFull(a: A, input: []const u8) !PrincipalInfo {
        var r = bytes.Reader{ .bytes = input };
        const out = try read(a, &r);
        errdefer out.deinit(a);
        try r.end();
        return out;
    }
};

pub const AuthResult = struct {
    authenticated: bool,
    principal: ?PrincipalInfo = null,

    pub fn write(self: AuthResult, w: *bytes.Writer) !void {
        try w.int(u8, @intFromBool(self.authenticated));
        if (self.authenticated) {
            try self.principal.?.write(w);
        }
    }

    pub fn read(a: A, input: []const u8) !AuthResult {
        var r = bytes.Reader{ .bytes = input };
        const auth = (try r.int(u8)) != 0;
        const p = if (auth) try PrincipalInfo.read(a, &r) else null;
        errdefer if (p) |pi| pi.deinit(a);
        try r.end();
        return .{ .authenticated = auth, .principal = p };
    }
};

pub const RoleView = struct {
    name: []const u8,
    builtin: bool = false,
    description: []const u8 = "",
    cluster_perms: u32 = 0,
    kind_rules: []const KindRule = &.{},

    pub fn deinit(self: RoleView, a: A) void {
        if (self.name.len != 0) a.free(self.name);
        if (self.description.len != 0) a.free(self.description);
        freeKindRules(a, self.kind_rules);
    }

    pub fn write(self: RoleView, w: *bytes.Writer) !void {
        try w.blob(self.name);
        try w.int(u8, @intFromBool(self.builtin));
        try w.blob(self.description);
        try w.int(u32, self.cluster_perms);
        try writeKindRules(w, self.kind_rules);
    }

    pub fn read(a: A, r: *bytes.Reader) !RoleView {
        const name = try r.blob();
        validateIdentifier(name) catch return error.InvalidIamResult;
        const b = (try r.int(u8)) != 0;
        const desc = try r.blob();
        if (desc.len > max_description_len or !std.unicode.utf8ValidateSlice(desc)) return error.InvalidIamResult;
        const cperms = try r.int(u32);
        const krules = readKindRulesAlloc(a, r) catch return error.InvalidIamResult;
        errdefer freeKindRules(a, krules);
        const name_owned = try a.dupe(u8, name);
        errdefer a.free(name_owned);
        const desc_owned = if (desc.len != 0) try a.dupe(u8, desc) else "";
        return .{
            .name = name_owned,
            .builtin = b,
            .description = desc_owned,
            .cluster_perms = cperms,
            .kind_rules = krules,
        };
    }

    pub fn readFull(a: A, input: []const u8) !RoleView {
        var r = bytes.Reader{ .bytes = input };
        const out = try read(a, &r);
        errdefer out.deinit(a);
        try r.end();
        return out;
    }
};

pub const RoleListResult = struct {
    roles: []const RoleView,

    pub fn write(self: RoleListResult, w: *bytes.Writer) !void {
        try w.int(u32, @intCast(self.roles.len));
        for (self.roles) |rv| try rv.write(w);
    }

    pub fn read(a: A, input: []const u8) !RoleListResult {
        var r = bytes.Reader{ .bytes = input };
        const n = try r.int(u32);
        if (n > max_list_items or n > (r.bytes.len - r.offset) / 17) return error.InvalidIamResult;
        if (n == 0) {
            try r.end();
            return .{ .roles = &.{} };
        }
        const items = try a.alloc(RoleView, n);
        var built: usize = 0;
        errdefer {
            for (items[0..built]) |rv| rv.deinit(a);
            a.free(items);
        }
        for (items) |*dst| {
            dst.* = try RoleView.read(a, &r);
            built += 1;
        }
        try r.end();
        return .{ .roles = items };
    }
};

pub const PutRoleInput = struct {
    domain: [16]u8,
    name: []const u8,
    description: []const u8 = "",
    cluster_perms: u32 = 0,
    kind_rules: []const KindRule = &.{},

    pub fn validate(self: PutRoleInput) !void {
        try validateIdentifier(self.name);
        if (self.description.len > max_description_len or !std.unicode.utf8ValidateSlice(self.description)) {
            return error.InvalidIamRequest;
        }
        if (!ClusterPerms.isValidMask(self.cluster_perms)) return error.InvalidIamRequest;
        try validateKindRules(self.kind_rules);
    }

    pub fn write(self: PutRoleInput, w: *bytes.Writer) !void {
        try self.validate();
        try w.put(&self.domain);
        try w.blob(self.name);
        try w.blob(self.description);
        try w.int(u32, self.cluster_perms);
        try writeKindRules(w, self.kind_rules);
    }

    pub fn read(a: A, input: []const u8, expected_domain: [16]u8) !PutRoleInput {
        var r = bytes.Reader{ .bytes = input };
        const dom = (try r.take(16))[0..16].*;
        if (!std.mem.eql(u8, &dom, &expected_domain)) return error.WrongDomain;
        const name = try r.blob();
        const desc = try r.blob();
        const cperms = try r.int(u32);
        const krules = try readKindRulesAlloc(a, &r);
        errdefer freeKindRules(a, krules);
        try r.end();
        const name_owned = if (name.len != 0) try a.dupe(u8, name) else "";
        errdefer if (name_owned.len != 0) a.free(name_owned);
        const desc_owned = if (desc.len != 0) try a.dupe(u8, desc) else "";
        errdefer if (desc_owned.len != 0) a.free(desc_owned);
        const out = PutRoleInput{
            .domain = dom,
            .name = name_owned,
            .description = desc_owned,
            .cluster_perms = cperms,
            .kind_rules = krules,
        };
        try out.validate();
        return out;
    }
};

pub const DeleteNameInput = struct {
    domain: [16]u8,
    name: []const u8,

    pub fn write(self: DeleteNameInput, w: *bytes.Writer) !void {
        try validateIdentifier(self.name);
        try w.put(&self.domain);
        try w.blob(self.name);
    }

    pub fn read(input: []const u8, expected_domain: [16]u8) !DeleteNameInput {
        var r = bytes.Reader{ .bytes = input };
        const dom = (try r.take(16))[0..16].*;
        if (!std.mem.eql(u8, &dom, &expected_domain)) return error.WrongDomain;
        const name = try r.blob();
        try r.end();
        try validateIdentifier(name);
        return .{ .domain = dom, .name = name };
    }
};

pub const DeleteResult = struct {
    deleted: bool,
    name: []const u8,

    pub fn write(self: DeleteResult, w: *bytes.Writer) !void {
        try w.int(u8, @intFromBool(self.deleted));
        try w.blob(self.name);
    }

    pub fn read(a: A, input: []const u8) !DeleteResult {
        var r = bytes.Reader{ .bytes = input };
        const del = (try r.int(u8)) != 0;
        const name = try r.blob();
        try r.end();
        validateIdentifier(name) catch return error.InvalidIamResult;
        return .{ .deleted = del, .name = try a.dupe(u8, name) };
    }
};

pub const UserView = struct {
    username: []const u8,
    enabled: bool = true,
    roles: []const []const u8 = &.{},
    principal_type: PrincipalType = .user,
    created_at_ms: u64 = 0,
    updated_at_ms: u64 = 0,

    pub fn write(self: UserView, w: *bytes.Writer) !void {
        try w.blob(self.username);
        try w.int(u8, @intFromBool(self.enabled));
        try writeStringSlice(w, self.roles);
        try w.int(u8, @intFromEnum(self.principal_type));
        try w.int(u64, self.created_at_ms);
        try w.int(u64, self.updated_at_ms);
    }

    pub fn deinit(self: UserView, a: A) void {
        if (self.username.len != 0) a.free(self.username);
        freeStringSlice(a, self.roles);
    }

    pub fn read(a: A, r: *bytes.Reader) !UserView {
        const uname = try r.blob();
        validateIdentifier(uname) catch return error.InvalidIamResult;
        const en = (try r.int(u8)) != 0;
        const roles = readStringSliceAlloc(a, r, max_roles_per_user, true) catch return error.InvalidIamResult;
        errdefer freeStringSlice(a, roles);
        const pt = std.enums.fromInt(PrincipalType, try r.int(u8)) orelse return error.InvalidIamResult;
        const created = try r.int(u64);
        const updated = try r.int(u64);
        const uname_owned = try a.dupe(u8, uname);
        return .{
            .username = uname_owned,
            .enabled = en,
            .roles = roles,
            .principal_type = pt,
            .created_at_ms = created,
            .updated_at_ms = updated,
        };
    }

    pub fn readFull(a: A, input: []const u8) !UserView {
        var r = bytes.Reader{ .bytes = input };
        const out = try read(a, &r);
        errdefer out.deinit(a);
        try r.end();
        return out;
    }
};

pub const UserListResult = struct {
    users: []const UserView,

    pub fn write(self: UserListResult, w: *bytes.Writer) !void {
        try w.int(u32, @intCast(self.users.len));
        for (self.users) |u| try u.write(w);
    }

    pub fn read(a: A, input: []const u8) !UserListResult {
        var r = bytes.Reader{ .bytes = input };
        const n = try r.int(u32);
        if (n > max_list_items or n > (r.bytes.len - r.offset) / 26) return error.InvalidIamResult;
        if (n == 0) {
            try r.end();
            return .{ .users = &.{} };
        }
        const items = try a.alloc(UserView, n);
        var built: usize = 0;
        errdefer {
            for (items[0..built]) |uv| uv.deinit(a);
            a.free(items);
        }
        for (items) |*dst| {
            dst.* = try UserView.read(a, &r);
            built += 1;
        }
        try r.end();
        return .{ .users = items };
    }
};

pub const PutUserInput = struct {
    domain: [16]u8,
    username: []const u8,
    password: ?[]const u8 = null,
    enabled: bool = true,
    roles: []const []const u8 = &.{},
    principal_type: PrincipalType = .user,

    pub fn validate(self: PutUserInput) !void {
        try validateIdentifier(self.username);
        if (self.password) |pw| {
            if (pw.len < 8 or pw.len > max_password_len or !std.unicode.utf8ValidateSlice(pw)) {
                return error.InvalidIamRequest;
            }
        }
        if (self.roles.len > max_roles_per_user) return error.InvalidIamRequest;
        for (self.roles) |rn| try validateIdentifier(rn);
    }

    pub fn write(self: PutUserInput, w: *bytes.Writer) !void {
        try self.validate();
        try w.put(&self.domain);
        try w.blob(self.username);
        try w.int(u8, @intFromBool(self.password != null));
        if (self.password) |pw| try w.blob(pw);
        try w.int(u8, @intFromBool(self.enabled));
        try writeStringSlice(w, self.roles);
        try w.int(u8, @intFromEnum(self.principal_type));
    }

    pub fn read(a: A, input: []const u8, expected_domain: [16]u8) !PutUserInput {
        var r = bytes.Reader{ .bytes = input };
        const dom = (try r.take(16))[0..16].*;
        if (!std.mem.eql(u8, &dom, &expected_domain)) return error.WrongDomain;
        const uname = try r.blob();
        const has_pw = (try r.int(u8)) != 0;
        const pw: ?[]const u8 = if (has_pw) try r.blob() else null;
        const en = (try r.int(u8)) != 0;
        const roles = try readStringSliceAlloc(a, &r, max_roles_per_user, true);
        errdefer freeStringSlice(a, roles);
        const pt = std.enums.fromInt(PrincipalType, try r.int(u8)) orelse return error.InvalidIamRequest;
        try r.end();
        const uname_owned = if (uname.len != 0) try a.dupe(u8, uname) else "";
        errdefer if (uname_owned.len != 0) a.free(uname_owned);
        const out = PutUserInput{
            .domain = dom,
            .username = uname_owned,
            .password = pw,
            .enabled = en,
            .roles = roles,
            .principal_type = pt,
        };
        try out.validate();
        return out;
    }
};

pub const ApiKeyView = struct {
    id: []const u8,
    name: []const u8,
    owner: []const u8,
    cluster_perms: u32 = 0,
    kind_rules: []const KindRule = &.{},
    created_at_ms: u64 = 0,
    expires_at_ms: u64 = 0,
    revoked: bool = false,

    pub fn deinit(self: ApiKeyView, a: A) void {
        if (self.id.len != 0) a.free(self.id);
        if (self.name.len != 0) a.free(self.name);
        if (self.owner.len != 0) a.free(self.owner);
        freeKindRules(a, self.kind_rules);
    }

    pub fn write(self: ApiKeyView, w: *bytes.Writer) !void {
        try w.blob(self.id);
        try w.blob(self.name);
        try w.blob(self.owner);
        try w.int(u32, self.cluster_perms);
        try writeKindRules(w, self.kind_rules);
        try w.int(u64, self.created_at_ms);
        try w.int(u64, self.expires_at_ms);
        try w.int(u8, @intFromBool(self.revoked));
    }

    pub fn read(a: A, r: *bytes.Reader) !ApiKeyView {
        const id = try r.blob();
        validateIdentifier(id) catch return error.InvalidIamResult;
        const name = try r.blob();
        if (name.len == 0 or name.len > max_name_len or !std.unicode.utf8ValidateSlice(name)) return error.InvalidIamResult;
        const owner = try r.blob();
        if (owner.len == 0 or owner.len > max_act_as_len or !std.unicode.utf8ValidateSlice(owner)) return error.InvalidIamResult;
        const cperms = try r.int(u32);
        const krules = readKindRulesAlloc(a, r) catch return error.InvalidIamResult;
        errdefer freeKindRules(a, krules);
        const created = try r.int(u64);
        const expires = try r.int(u64);
        const rev = (try r.int(u8)) != 0;
        const id_owned = try a.dupe(u8, id);
        errdefer a.free(id_owned);
        const name_owned = try a.dupe(u8, name);
        errdefer a.free(name_owned);
        const owner_owned = try a.dupe(u8, owner);
        return .{
            .id = id_owned,
            .name = name_owned,
            .owner = owner_owned,
            .cluster_perms = cperms,
            .kind_rules = krules,
            .created_at_ms = created,
            .expires_at_ms = expires,
            .revoked = rev,
        };
    }
};

pub const ApiKeyListResult = struct {
    api_keys: []const ApiKeyView,

    pub fn write(self: ApiKeyListResult, w: *bytes.Writer) !void {
        try w.int(u32, @intCast(self.api_keys.len));
        for (self.api_keys) |k| try k.write(w);
    }

    pub fn read(a: A, input: []const u8) !ApiKeyListResult {
        var r = bytes.Reader{ .bytes = input };
        const n = try r.int(u32);
        if (n > max_list_items or n > (r.bytes.len - r.offset) / 37) return error.InvalidIamResult;
        if (n == 0) {
            try r.end();
            return .{ .api_keys = &.{} };
        }
        const items = try a.alloc(ApiKeyView, n);
        var built: usize = 0;
        errdefer {
            for (items[0..built]) |kv| kv.deinit(a);
            a.free(items);
        }
        for (items) |*dst| {
            dst.* = try ApiKeyView.read(a, &r);
            built += 1;
        }
        try r.end();
        return .{ .api_keys = items };
    }
};

pub const CreateApiKeyInput = struct {
    domain: [16]u8,
    name: []const u8,
    cluster_perms: u32 = 0,
    kind_rules: []const KindRule = &.{},
    /// Optional relative lifetime in milliseconds (`0` = no expiration).
    ttl_ms: u64 = 0,

    pub fn validate(self: CreateApiKeyInput) !void {
        if (self.name.len == 0 or self.name.len > max_name_len or !std.unicode.utf8ValidateSlice(self.name)) {
            return error.InvalidIamRequest;
        }
        for (self.name) |c| {
            if (c < 0x20 or c == 0x7F) return error.InvalidIamRequest;
        }
        if (!ClusterPerms.isValidMask(self.cluster_perms)) return error.InvalidIamRequest;
        try validateKindRules(self.kind_rules);
    }

    pub fn write(self: CreateApiKeyInput, w: *bytes.Writer) !void {
        try self.validate();
        try w.put(&self.domain);
        try w.blob(self.name);
        try w.int(u32, self.cluster_perms);
        try writeKindRules(w, self.kind_rules);
        try w.int(u64, self.ttl_ms);
    }

    pub fn read(a: A, input: []const u8, expected_domain: [16]u8) !CreateApiKeyInput {
        var r = bytes.Reader{ .bytes = input };
        const dom = (try r.take(16))[0..16].*;
        if (!std.mem.eql(u8, &dom, &expected_domain)) return error.WrongDomain;
        const name = try r.blob();
        const cperms = try r.int(u32);
        const krules = try readKindRulesAlloc(a, &r);
        errdefer freeKindRules(a, krules);
        const ttl = try r.int(u64);
        try r.end();
        const name_owned = if (name.len != 0) try a.dupe(u8, name) else "";
        errdefer if (name_owned.len != 0) a.free(name_owned);
        const out = CreateApiKeyInput{
            .domain = dom,
            .name = name_owned,
            .cluster_perms = cperms,
            .kind_rules = krules,
            .ttl_ms = ttl,
        };
        try out.validate();
        return out;
    }
};

pub const CreateApiKeyResult = struct {
    api_key: ApiKeyView,
    /// Full plaintext secret (`brn_<id>_<hex>`), returned ONCE at creation time.
    secret: []const u8,

    pub fn write(self: CreateApiKeyResult, w: *bytes.Writer) !void {
        try self.api_key.write(w);
        try w.blob(self.secret);
    }

    pub fn read(a: A, input: []const u8) !CreateApiKeyResult {
        var r = bytes.Reader{ .bytes = input };
        const view = try ApiKeyView.read(a, &r);
        errdefer view.deinit(a);
        const sec = try r.blob();
        try r.end();
        if (sec.len == 0 or sec.len > max_secret_len or !std.unicode.utf8ValidateSlice(sec)) {
            return error.InvalidIamResult;
        }
        return .{ .api_key = view, .secret = try a.dupe(u8, sec) };
    }
};

test "ZS-330 wire.iam pattern matching, subset enforcement, and DTO codec roundtrips" {
    const a = std.testing.allocator;

    // 1. Pattern matching (`*`, exact, `prefix-*`).
    try std.testing.expect(matchKindPattern("*", "article"));
    try std.testing.expect(matchKindPattern("article", "article"));
    try std.testing.expect(!matchKindPattern("article", "articles"));
    try std.testing.expect(matchKindPattern("logs-*", "logs-2026"));
    try std.testing.expect(!matchKindPattern("logs-*", "metrics-2026"));

    // 2. Sound subset check prevents wildcard / prefix escalation.
    const sup = [_]KindRule{
        .{ .pattern = "logs-*", .actions = KindActions.read | KindActions.write },
        .{ .pattern = "article", .actions = KindActions.read },
    };
    try std.testing.expect(isKindRulesSubset(&.{.{ .pattern = "logs-app", .actions = KindActions.read }}, &sup));
    try std.testing.expect(isKindRulesSubset(&.{.{ .pattern = "logs-app-*", .actions = KindActions.write }}, &sup));
    try std.testing.expect(!isKindRulesSubset(&.{.{ .pattern = "logs-app", .actions = KindActions.delete }}, &sup));
    try std.testing.expect(!isKindRulesSubset(&.{.{ .pattern = "*", .actions = KindActions.read }}, &sup));
    try std.testing.expect(!isKindRulesSubset(&.{.{ .pattern = "log*", .actions = KindActions.read }}, &sup));
    try std.testing.expect(!isKindRulesSubset(&.{.{ .pattern = "article", .actions = KindActions.write }}, &sup));
    try std.testing.expect(isKindRulesSubset(&.{.{ .pattern = "*", .actions = KindActions.read }}, &.{.{ .pattern = "*", .actions = KindActions.all }}));

    // 3. `validateActAs` accepts only `user:<id>` or `apikey:<id>`.
    try validateActAs("user:alice");
    try validateActAs("apikey:k1234abcd");
    try std.testing.expectError(error.InvalidIamRequest, validateActAs("admin"));
    try std.testing.expectError(error.InvalidIamRequest, validateActAs("user:bad space"));

    // 4. Codec roundtrip for `PutRoleInput` & `AuthResult`.
    const dom: [16]u8 = @splat(0x5A);
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();

    const pr_in = PutRoleInput{
        .domain = dom,
        .name = "log_writer",
        .description = "Write application logs",
        .cluster_perms = ClusterPerms.cluster_monitor | ClusterPerms.schema_read,
        .kind_rules = &sup,
    };
    var count = bytes.Writer{};
    try pr_in.write(&count);
    const buf = try a.alloc(u8, count.offset);
    defer a.free(buf);
    var w = bytes.Writer{ .bytes = buf };
    try pr_in.write(&w);
    const pr_dec = try PutRoleInput.read(aa, buf, dom);
    try std.testing.expectEqualStrings("log_writer", pr_dec.name);
    try std.testing.expectEqual(pr_in.cluster_perms, pr_dec.cluster_perms);
    try std.testing.expectEqual(@as(usize, 2), pr_dec.kind_rules.len);

    const auth_res = AuthResult{
        .authenticated = true,
        .principal = .{
            .principal = "user:alice",
            .principal_type = .user,
            .roles = &.{"operator"},
            .cluster_perms = ClusterPerms.cluster_monitor,
            .kind_rules = &sup,
            .expires_at_ms = 0,
        },
    };
    var ac = bytes.Writer{};
    try auth_res.write(&ac);
    const abuf = try a.alloc(u8, ac.offset);
    defer a.free(abuf);
    var aw = bytes.Writer{ .bytes = abuf };
    try auth_res.write(&aw);
    const adec = try AuthResult.read(aa, abuf);
    try std.testing.expect(adec.authenticated);
    try std.testing.expectEqualStrings("user:alice", adec.principal.?.principal);
    try std.testing.expectEqual(PrincipalType.user, adec.principal.?.principal_type);

    // 5. ZS-375: empty pattern in `isKindRulesSubset` returns false without underflow,
    //    and failing `.read()` calls on GPA (`std.testing.allocator`) leak zero bytes.
    try std.testing.expect(!isKindRulesSubset(&.{.{ .pattern = "", .actions = KindActions.read }}, &sup));

    // Malformed PutRoleInput (trailing byte after valid rules) leaks 0 bytes on `std.testing.allocator`.
    var trail = try a.alloc(u8, buf.len + 1);
    defer a.free(trail);
    @memcpy(trail[0..buf.len], buf);
    trail[buf.len] = 0xAA;
    try std.testing.expectError(error.TrailingInput, PutRoleInput.read(a, trail, dom));

    // Truncated AuthResult & CreateApiKeyResult (invalid empty secret) leak 0 bytes on `std.testing.allocator`.
    var trail_auth = try a.alloc(u8, abuf.len + 1);
    defer a.free(trail_auth);
    @memcpy(trail_auth[0..abuf.len], abuf);
    trail_auth[abuf.len] = 0xBB;
    try std.testing.expectError(error.TrailingInput, AuthResult.read(a, trail_auth));

    const bad_ck = CreateApiKeyResult{
        .api_key = .{ .id = "k1", .name = "key", .owner = "user:alice", .kind_rules = &sup },
        .secret = "",
    };
    var ckw_m = bytes.Writer{};
    try bad_ck.write(&ckw_m);
    const ck_buf = try a.alloc(u8, ckw_m.offset);
    defer a.free(ck_buf);
    var ckw = bytes.Writer{ .bytes = ck_buf };
    try bad_ck.write(&ckw);
    try std.testing.expectError(error.InvalidIamResult, CreateApiKeyResult.read(a, ck_buf));

    // PrincipalInfo.read rejects empty and non-UTF-8 role entries without leaking prior allocations.
    for ([_][]const []const u8{ &.{ "operator", "" }, &.{ "operator", "\xff\xfe" } }) |bad_roles| {
        const bad_auth = AuthResult{
            .authenticated = true,
            .principal = .{
                .principal = "user:alice",
                .principal_type = .user,
                .roles = bad_roles,
                .cluster_perms = ClusterPerms.cluster_monitor,
                .kind_rules = &sup,
                .expires_at_ms = 0,
            },
        };
        var bam = bytes.Writer{};
        try bad_auth.write(&bam);
        const babuf = try a.alloc(u8, bam.offset);
        defer a.free(babuf);
        var baw = bytes.Writer{ .bytes = babuf };
        try bad_auth.write(&baw);
        try std.testing.expectError(error.InvalidIamResult, AuthResult.read(a, babuf));
    }
}
