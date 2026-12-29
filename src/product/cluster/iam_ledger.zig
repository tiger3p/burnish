//! Self-Contained Group 0 (`Meta-Raft`) IAM/RBAC Ledger (`ZS-330`).
//!
//! Ownership & Safety Invariants (`AGENTS.md §1, §3`, `DESIGN-PLATFORM §4`):
//! - Independent sub-component owned by `MetaState` (zero god-object sprawl).
//! - Built-in 5 roles (`superadmin`, `operator`, `schema_admin`, `security_admin`,
//!   `viewer`) live in a comptime table: zero heap overhead on empty clusters and
//!   impossible to delete or weaken.
//! - Atomically enforces the last-active-`superadmin` anti-lockout invariant on
//!   user update and user deletion inside deterministic `Meta-Raft` apply.
//! - Stores ONLY PHC Argon2id password hashes and SHA-256 API key digests (never
//!   plaintext passwords or API key secrets).
const std = @import("std");
const A = std.mem.Allocator;
const codec = @import("../codec.zig");
const wire = @import("../../protocol/client/root.zig");
const CP = wire.iam.ClusterPerms;
const KA = wire.iam.KindActions;

const all_kinds_all = [_]wire.iam.KindRule{.{ .pattern = "*", .actions = KA.all }};
const all_kinds_read = [_]wire.iam.KindRule{.{ .pattern = "*", .actions = KA.read }};

/// Immutable built-in 5 roles (`DESIGN-PLATFORM §4`).
/// Note: `operator`, `schema_admin`, and `security_admin` intentionally grant ZERO
/// implicit customer document read access (`kind_rules = &.{}`).
pub const builtin_roles = [_]wire.iam.RoleView{
    .{
        .name = "superadmin",
        .builtin = true,
        .description = "Full cluster administration and all collection data access",
        .cluster_perms = CP.all_cluster | CP.impersonate,
        .kind_rules = &all_kinds_all,
    },
    .{
        .name = "operator",
        .builtin = true,
        .description = "Cluster monitoring, topology management, and backup/restore operations",
        .cluster_perms = CP.cluster_monitor | CP.schema_read | CP.cluster_topology | CP.cluster_backup,
        .kind_rules = &.{},
    },
    .{
        .name = "schema_admin",
        .builtin = true,
        .description = "Collection lifecycle, schema evolution, and text analysis management",
        .cluster_perms = CP.cluster_monitor | CP.schema_read | CP.schema_manage,
        .kind_rules = &.{},
    },
    .{
        .name = "security_admin",
        .builtin = true,
        .description = "Users, roles, API keys, encryption rotation, and audit log administration",
        .cluster_perms = CP.cluster_monitor | CP.cluster_security | CP.audit_read,
        .kind_rules = &.{},
    },
    .{
        .name = "viewer",
        .builtin = true,
        .description = "Read-only cluster monitoring, schema inspection, and document search",
        .cluster_perms = CP.cluster_monitor | CP.schema_read,
        .kind_rules = &all_kinds_read,
    },
};

pub fn findBuiltinRole(name: []const u8) ?wire.iam.RoleView {
    for (builtin_roles) |r| {
        if (std.mem.eql(u8, r.name, name)) return r;
    }
    return null;
}

pub fn isBuiltinRole(name: []const u8) bool {
    return findBuiltinRole(name) != null;
}

pub const OwnedKindRule = struct {
    pattern: []u8,
    actions: u8,
};

pub const RoleRecord = struct {
    name: []u8,
    description: []u8,
    cluster_perms: u32,
    kind_rules: []OwnedKindRule,

    pub fn deinit(self: *RoleRecord, a: A) void {
        a.free(self.name);
        if (self.description.len != 0) a.free(self.description);
        for (self.kind_rules) |r| a.free(r.pattern);
        if (self.kind_rules.len != 0) a.free(self.kind_rules);
        self.* = undefined;
    }
};

pub const UserRecord = struct {
    username: []u8,
    /// PHC-encoded Argon2id hash (`$argon2id$v=19$...`).
    password_hash: []u8,
    enabled: bool,
    roles: [][]u8,
    principal_type: wire.iam.PrincipalType,
    created_at_ms: u64,
    updated_at_ms: u64,

    pub fn deinit(self: *UserRecord, a: A) void {
        a.free(self.username);
        if (self.password_hash.len != 0) {
            std.crypto.secureZero(u8, self.password_hash);
            a.free(self.password_hash);
        }
        for (self.roles) |r| a.free(r);
        if (self.roles.len != 0) a.free(self.roles);
        self.* = undefined;
    }

    pub fn hasRole(self: *const UserRecord, role_name: []const u8) bool {
        for (self.roles) |r| {
            if (std.mem.eql(u8, r, role_name)) return true;
        }
        return false;
    }
};

pub const ApiKeyRecord = struct {
    id: []u8,
    name: []u8,
    owner: []u8,
    token_sha256: [32]u8,
    cluster_perms: u32,
    kind_rules: []OwnedKindRule,
    created_at_ms: u64,
    expires_at_ms: u64,
    revoked: bool,

    pub fn deinit(self: *ApiKeyRecord, a: A) void {
        a.free(self.id);
        a.free(self.name);
        a.free(self.owner);
        for (self.kind_rules) |r| a.free(r.pattern);
        if (self.kind_rules.len != 0) a.free(self.kind_rules);
        self.* = undefined;
    }
};

pub const BootstrapAdminCmd = struct {
    username: []const u8,
    password_hash: []const u8,
    now_ms: u64,
};

pub const PutRoleCmd = struct {
    name: []const u8,
    description: []const u8,
    cluster_perms: u32,
    kind_rules: []const wire.iam.KindRule,
};

pub const DeleteNameCmd = struct {
    name: []const u8,
};

pub const PutUserCmd = struct {
    username: []const u8,
    password_hash: ?[]const u8 = null,
    enabled: bool = true,
    roles: []const []const u8 = &.{},
    principal_type: wire.iam.PrincipalType = .user,
    now_ms: u64 = 0,
};

pub const PutApiKeyCmd = struct {
    id: []const u8,
    name: []const u8,
    owner: []const u8,
    token_sha256: [32]u8,
    cluster_perms: u32,
    kind_rules: []const wire.iam.KindRule,
    created_at_ms: u64,
    expires_at_ms: u64,
};

pub const snapshot_tag = "IAM1";

pub const Ledger = struct {
    roles: std.StringHashMapUnmanaged(RoleRecord) = .empty,
    users: std.StringHashMapUnmanaged(UserRecord) = .empty,
    api_keys: std.StringHashMapUnmanaged(ApiKeyRecord) = .empty,
    version: u64 = 0,

    pub fn init() Ledger {
        return .{};
    }

    pub fn deinit(self: *Ledger, a: A) void {
        var rit = self.roles.valueIterator();
        while (rit.next()) |r| r.deinit(a);
        self.roles.deinit(a);

        var uit = self.users.valueIterator();
        while (uit.next()) |u| u.deinit(a);
        self.users.deinit(a);

        var kit = self.api_keys.valueIterator();
        while (kit.next()) |k| k.deinit(a);
        self.api_keys.deinit(a);
        self.* = undefined;
    }

    pub fn roleExists(self: *const Ledger, name: []const u8) bool {
        return isBuiltinRole(name) or self.roles.contains(name);
    }

    pub fn activeSuperadminCountExcluding(self: *const Ledger, exclude_user: []const u8) usize {
        var count: usize = 0;
        var it = self.users.valueIterator();
        while (it.next()) |u| {
            if (std.mem.eql(u8, u.username, exclude_user)) continue;
            if (u.enabled and u.hasRole("superadmin")) count += 1;
        }
        return count;
    }

    pub fn wouldLockOutLastSuperadmin(
        self: *const Ledger,
        username: []const u8,
        next_enabled: bool,
        next_roles: []const []const u8,
    ) bool {
        const cur = self.users.get(username) orelse return false;
        if (!cur.enabled or !cur.hasRole("superadmin")) return false;
        var stays_superadmin = false;
        if (next_enabled) {
            for (next_roles) |rn| {
                if (std.mem.eql(u8, rn, "superadmin")) {
                    stays_superadmin = true;
                    break;
                }
            }
        }
        if (stays_superadmin) return false;
        return self.activeSuperadminCountExcluding(username) == 0;
    }

    /// Resolve effective `(cluster_perms, kind_rules)` for a list of role names into `aa`.
    pub fn resolveRolesEffective(
        self: *const Ledger,
        aa: A,
        role_names: []const []const u8,
    ) !struct { cluster_perms: u32, kind_rules: []wire.iam.KindRule } {
        var cperms: u32 = 0;
        var rules: std.ArrayList(wire.iam.KindRule) = .empty;
        for (role_names) |rn| {
            if (findBuiltinRole(rn)) |br| {
                cperms |= br.cluster_perms;
                for (br.kind_rules) |kr| {
                    try rules.append(aa, .{ .pattern = try aa.dupe(u8, kr.pattern), .actions = kr.actions });
                }
            } else if (self.roles.get(rn)) |cr| {
                cperms |= cr.cluster_perms;
                for (cr.kind_rules) |kr| {
                    try rules.append(aa, .{ .pattern = try aa.dupe(u8, kr.pattern), .actions = kr.actions });
                }
            }
        }
        return .{ .cluster_perms = cperms, .kind_rules = rules.items };
    }

    // ========================================================================
    // Command Encoding (called by `meta_state.encodeCommand`)
    // ========================================================================

    pub fn writeBootstrapAdmin(w: *codec.Writer, cmd: BootstrapAdminCmd) !void {
        try w.blob(cmd.username);
        try w.blob(cmd.password_hash);
        try w.int(u64, cmd.now_ms);
    }

    pub fn writePutRole(w: *codec.Writer, cmd: PutRoleCmd) !void {
        try w.blob(cmd.name);
        try w.blob(cmd.description);
        try w.int(u32, cmd.cluster_perms);
        try writeKindRulesCodec(w, cmd.kind_rules);
    }

    pub fn writeDeleteName(w: *codec.Writer, cmd: DeleteNameCmd) !void {
        try w.blob(cmd.name);
    }

    pub fn writePutUser(w: *codec.Writer, cmd: PutUserCmd) !void {
        try w.blob(cmd.username);
        try w.int(u8, @intFromBool(cmd.password_hash != null));
        if (cmd.password_hash) |ph| try w.blob(ph);
        try w.int(u8, @intFromBool(cmd.enabled));
        try w.int(u32, @intCast(cmd.roles.len));
        for (cmd.roles) |rn| try w.blob(rn);
        try w.int(u8, @intFromEnum(cmd.principal_type));
        try w.int(u64, cmd.now_ms);
    }

    pub fn writePutApiKey(w: *codec.Writer, cmd: PutApiKeyCmd) !void {
        try w.blob(cmd.id);
        try w.blob(cmd.name);
        try w.blob(cmd.owner);
        try w.bytes.appendSlice(w.allocator, &cmd.token_sha256);
        try w.int(u32, cmd.cluster_perms);
        try writeKindRulesCodec(w, cmd.kind_rules);
        try w.int(u64, cmd.created_at_ms);
        try w.int(u64, cmd.expires_at_ms);
    }

    // ========================================================================
    // Deterministic Meta-Raft Command Apply (tags 23..29)
    // ========================================================================

    pub fn applyCommand(self: *Ledger, a: A, tag: u8, r: *codec.Reader) !void {
        switch (tag) {
            23 => { // iam_bootstrap_admin (idempotent: only applies when users.count() == 0)
                const username = try r.blob();
                const pw_hash = try r.blob();
                const now_ms = try r.int(u64);
                try r.end();
                if (username.len == 0 or pw_hash.len == 0) return error.CorruptRecord;
                if (self.users.count() != 0) return;

                const u_copy = try a.dupe(u8, username);
                errdefer a.free(u_copy);
                const h_copy = try a.dupe(u8, pw_hash);
                errdefer a.free(h_copy);
                const roles = try a.alloc([]u8, 1);
                errdefer a.free(roles);
                roles[0] = try a.dupe(u8, "superadmin");
                errdefer a.free(roles[0]);

                try self.users.put(a, u_copy, .{
                    .username = u_copy,
                    .password_hash = h_copy,
                    .enabled = true,
                    .roles = roles,
                    .principal_type = .user,
                    .created_at_ms = now_ms,
                    .updated_at_ms = now_ms,
                });
                self.version += 1;
            },
            24 => { // iam_put_role
                const name = try r.blob();
                const desc = try r.blob();
                const cperms = try r.int(u32);
                const rules = try readOwnedKindRules(a, r);
                var rules_owned = true;
                defer if (rules_owned) freeOwnedKindRules(a, rules);
                try r.end();

                if (name.len == 0 or !CP.isValidMask(cperms)) return error.CorruptRecord;
                if (isBuiltinRole(name)) return; // built-in roles are immutable

                const name_copy = try a.dupe(u8, name);
                errdefer a.free(name_copy);
                const desc_copy = if (desc.len != 0) try a.dupe(u8, desc) else @as([]u8, &.{});
                errdefer if (desc_copy.len != 0) a.free(desc_copy);

                try self.roles.ensureUnusedCapacity(a, 1);
                if (self.roles.fetchRemove(name)) |kv| {
                    var old = kv.value;
                    old.deinit(a);
                }
                rules_owned = false;
                self.roles.putAssumeCapacity(name_copy, .{
                    .name = name_copy,
                    .description = desc_copy,
                    .cluster_perms = cperms,
                    .kind_rules = rules,
                });
                self.version += 1;
            },
            25 => { // iam_delete_role
                const name = try r.blob();
                try r.end();
                if (name.len == 0 or isBuiltinRole(name)) return;
                if (!self.roles.contains(name)) return;

                // Pre-allocate replacement role slices for all users referencing `name`
                // BEFORE mutating `self.roles` or `self.users` so OOM leaves state untouched.
                const Update = struct { user: *UserRecord, next_roles: [][]u8 };
                var updates: std.ArrayList(Update) = .empty;
                defer updates.deinit(a);
                errdefer for (updates.items) |upd| {
                    if (upd.next_roles.len != 0) a.free(upd.next_roles);
                };

                var uit = self.users.valueIterator();
                while (uit.next()) |u| {
                    var kept: usize = 0;
                    for (u.roles) |rn| {
                        if (!std.mem.eql(u8, rn, name)) kept += 1;
                    }
                    if (kept == u.roles.len) continue;
                    try updates.ensureUnusedCapacity(a, 1);
                    const next_roles = if (kept == 0) @as([][]u8, &.{}) else try a.alloc([]u8, kept);
                    var wi: usize = 0;
                    for (u.roles) |rn| {
                        if (!std.mem.eql(u8, rn, name)) {
                            next_roles[wi] = rn;
                            wi += 1;
                        }
                    }
                    updates.appendAssumeCapacity(.{ .user = u, .next_roles = next_roles });
                }

                // Infallible commit point: remove role and strip dangling references from users.
                var old = self.roles.fetchRemove(name).?.value;
                old.deinit(a);
                for (updates.items) |upd| {
                    for (upd.user.roles) |rn| {
                        if (std.mem.eql(u8, rn, name)) a.free(rn);
                    }
                    if (upd.user.roles.len != 0) a.free(upd.user.roles);
                    upd.user.roles = upd.next_roles;
                }
                self.version += 1;
            },
            26 => { // iam_put_user
                const username = try r.blob();
                const has_pw = (try r.int(u8)) != 0;
                const pw_hash: ?[]const u8 = if (has_pw) try r.blob() else null;
                const enabled = (try r.int(u8)) != 0;
                const rc = try r.int(u32);
                if (rc > wire.iam.max_roles_per_user) return error.CorruptRecord;
                const raw_roles = try a.alloc([]const u8, rc);
                defer a.free(raw_roles);
                for (raw_roles) |*dst| dst.* = try r.blob();
                const pt = std.enums.fromInt(wire.iam.PrincipalType, try r.int(u8)) orelse return error.CorruptRecord;
                const now_ms = try r.int(u64);
                try r.end();

                if (username.len == 0) return error.CorruptRecord;
                // Deterministic CAS guards: all assigned roles must exist, create requires a password hash,
                // and last active superadmin cannot be disabled or stripped of `superadmin`.
                for (raw_roles) |rn| {
                    if (!self.roleExists(rn)) return;
                }
                const existing = self.users.get(username);
                if (existing == null and (pw_hash == null or pw_hash.?.len == 0)) return;
                if (self.wouldLockOutLastSuperadmin(username, enabled, raw_roles)) return;

                const u_copy = try a.dupe(u8, username);
                errdefer a.free(u_copy);
                const eff_hash_src = if (pw_hash) |ph| ph else existing.?.password_hash;
                const h_copy = try a.dupe(u8, eff_hash_src);
                errdefer {
                    std.crypto.secureZero(u8, h_copy);
                    a.free(h_copy);
                }
                const roles_owned = try cloneOwnedStrings(a, raw_roles);
                errdefer freeOwnedStrings(a, roles_owned);

                const created_at = if (existing) |ex| ex.created_at_ms else now_ms;
                try self.users.ensureUnusedCapacity(a, 1);
                if (self.users.fetchRemove(username)) |kv| {
                    var old = kv.value;
                    old.deinit(a);
                }
                self.users.putAssumeCapacity(u_copy, .{
                    .username = u_copy,
                    .password_hash = h_copy,
                    .enabled = enabled,
                    .roles = roles_owned,
                    .principal_type = pt,
                    .created_at_ms = created_at,
                    .updated_at_ms = now_ms,
                });
                self.version += 1;
            },
            27 => { // iam_delete_user
                const username = try r.blob();
                try r.end();
                if (username.len == 0) return error.CorruptRecord;
                if (self.wouldLockOutLastSuperadmin(username, false, &.{})) return;
                if (self.users.fetchRemove(username)) |kv| {
                    var old = kv.value;
                    old.deinit(a);
                    self.version += 1;
                }
            },
            28 => { // iam_put_api_key
                const id = try r.blob();
                const name = try r.blob();
                const owner = try r.blob();
                const sha = (try r.take(32))[0..32].*;
                const cperms = try r.int(u32);
                const rules = try readOwnedKindRules(a, r);
                var rules_owned = true;
                defer if (rules_owned) freeOwnedKindRules(a, rules);
                const created = try r.int(u64);
                const expires = try r.int(u64);
                try r.end();

                if (id.len == 0 or name.len == 0 or owner.len == 0 or !CP.isValidMask(cperms)) return error.CorruptRecord;
                if (self.api_keys.contains(id)) return; // idempotent CAS no-op on collision

                const id_c = try a.dupe(u8, id);
                errdefer a.free(id_c);
                const name_c = try a.dupe(u8, name);
                errdefer a.free(name_c);
                const owner_c = try a.dupe(u8, owner);
                errdefer a.free(owner_c);

                try self.api_keys.ensureUnusedCapacity(a, 1);
                rules_owned = false;
                self.api_keys.putAssumeCapacity(id_c, .{
                    .id = id_c,
                    .name = name_c,
                    .owner = owner_c,
                    .token_sha256 = sha,
                    .cluster_perms = cperms,
                    .kind_rules = rules,
                    .created_at_ms = created,
                    .expires_at_ms = expires,
                    .revoked = false,
                });
                self.version += 1;
            },
            29 => { // iam_revoke_api_key
                const id = try r.blob();
                try r.end();
                if (id.len == 0) return error.CorruptRecord;
                if (self.api_keys.getPtr(id)) |rec| {
                    if (!rec.revoked) {
                        rec.revoked = true;
                        self.version += 1;
                    }
                }
            },
            else => return error.CorruptRecord,
        }
    }

    // ========================================================================
    // Snapshot Serialization (`"IAM1"` trailing section in `BRMETAS2`)
    // ========================================================================

    pub fn encodeSnapshot(self: *const Ledger, w: *codec.Writer) !void {
        try w.bytes.appendSlice(w.allocator, snapshot_tag);
        try w.int(u64, self.version);

        try w.int(u32, @intCast(self.roles.count()));
        var rit = self.roles.valueIterator();
        while (rit.next()) |rec| {
            try w.blob(rec.name);
            try w.blob(rec.description);
            try w.int(u32, rec.cluster_perms);
            try writeOwnedKindRulesCodec(w, rec.kind_rules);
        }

        try w.int(u32, @intCast(self.users.count()));
        var uit = self.users.valueIterator();
        while (uit.next()) |rec| {
            try w.blob(rec.username);
            try w.blob(rec.password_hash);
            try w.int(u8, @intFromBool(rec.enabled));
            try w.int(u32, @intCast(rec.roles.len));
            for (rec.roles) |rn| try w.blob(rn);
            try w.int(u8, @intFromEnum(rec.principal_type));
            try w.int(u64, rec.created_at_ms);
            try w.int(u64, rec.updated_at_ms);
        }

        try w.int(u32, @intCast(self.api_keys.count()));
        var kit = self.api_keys.valueIterator();
        while (kit.next()) |rec| {
            try w.blob(rec.id);
            try w.blob(rec.name);
            try w.blob(rec.owner);
            try w.bytes.appendSlice(w.allocator, &rec.token_sha256);
            try w.int(u32, rec.cluster_perms);
            try writeOwnedKindRulesCodec(w, rec.kind_rules);
            try w.int(u64, rec.created_at_ms);
            try w.int(u64, rec.expires_at_ms);
            try w.int(u8, @intFromBool(rec.revoked));
        }
    }

    pub fn decodeSnapshot(self: *Ledger, a: A, r: *codec.Reader) !void {
        const tag = try r.take(snapshot_tag.len);
        if (!std.mem.eql(u8, tag, snapshot_tag)) return error.CorruptSnapshot;
        self.version = try r.int(u64);

        const role_n = try r.count(12);
        for (0..role_n) |_| {
            const name = try a.dupe(u8, try r.blob());
            errdefer a.free(name);
            const desc_raw = try r.blob();
            const desc = if (desc_raw.len != 0) try a.dupe(u8, desc_raw) else @as([]u8, &.{});
            errdefer if (desc.len != 0) a.free(desc);
            const cperms = try r.int(u32);
            const rules = try readOwnedKindRules(a, r);
            errdefer freeOwnedKindRules(a, rules);
            if (self.roles.contains(name)) return error.CorruptSnapshot;
            try self.roles.put(a, name, .{
                .name = name,
                .description = desc,
                .cluster_perms = cperms,
                .kind_rules = rules,
            });
        }

        const user_n = try r.count(26);
        for (0..user_n) |_| {
            const uname = try a.dupe(u8, try r.blob());
            errdefer a.free(uname);
            const ph = try a.dupe(u8, try r.blob());
            errdefer {
                std.crypto.secureZero(u8, ph);
                a.free(ph);
            }
            const enabled = (try r.int(u8)) != 0;
            const rc = try r.int(u32);
            if (rc > wire.iam.max_roles_per_user) return error.CorruptSnapshot;
            const raw_roles = try a.alloc([]const u8, rc);
            defer a.free(raw_roles);
            for (raw_roles) |*dst| dst.* = try r.blob();
            const roles = try cloneOwnedStrings(a, raw_roles);
            errdefer freeOwnedStrings(a, roles);
            const pt = std.enums.fromInt(wire.iam.PrincipalType, try r.int(u8)) orelse return error.CorruptSnapshot;
            const created = try r.int(u64);
            const updated = try r.int(u64);
            if (self.users.contains(uname)) return error.CorruptSnapshot;
            try self.users.put(a, uname, .{
                .username = uname,
                .password_hash = ph,
                .enabled = enabled,
                .roles = roles,
                .principal_type = pt,
                .created_at_ms = created,
                .updated_at_ms = updated,
            });
        }

        const key_n = try r.count(60);
        for (0..key_n) |_| {
            const id = try a.dupe(u8, try r.blob());
            errdefer a.free(id);
            const name = try a.dupe(u8, try r.blob());
            errdefer a.free(name);
            const owner = try a.dupe(u8, try r.blob());
            errdefer a.free(owner);
            const sha = (try r.take(32))[0..32].*;
            const cperms = try r.int(u32);
            const rules = try readOwnedKindRules(a, r);
            errdefer freeOwnedKindRules(a, rules);
            const created = try r.int(u64);
            const expires = try r.int(u64);
            const revoked = (try r.int(u8)) != 0;
            if (self.api_keys.contains(id)) return error.CorruptSnapshot;
            try self.api_keys.put(a, id, .{
                .id = id,
                .name = name,
                .owner = owner,
                .token_sha256 = sha,
                .cluster_perms = cperms,
                .kind_rules = rules,
                .created_at_ms = created,
                .expires_at_ms = expires,
                .revoked = revoked,
            });
        }
    }
};

fn writeKindRulesCodec(w: *codec.Writer, rules: []const wire.iam.KindRule) !void {
    try w.int(u32, @intCast(rules.len));
    for (rules) |kr| {
        try w.blob(kr.pattern);
        try w.int(u8, kr.actions);
    }
}

fn writeOwnedKindRulesCodec(w: *codec.Writer, rules: []const OwnedKindRule) !void {
    try w.int(u32, @intCast(rules.len));
    for (rules) |kr| {
        try w.blob(kr.pattern);
        try w.int(u8, kr.actions);
    }
}

fn readOwnedKindRules(a: A, r: *codec.Reader) ![]OwnedKindRule {
    const n = try r.int(u32);
    if (n > wire.iam.max_kind_rules) return error.CorruptRecord;
    if (n == 0) return &.{};
    const out = try a.alloc(OwnedKindRule, n);
    var filled: usize = 0;
    errdefer {
        for (out[0..filled]) |kr| a.free(kr.pattern);
        a.free(out);
    }
    for (out) |*dst| {
        const pat = try r.blob();
        const act = try r.int(u8);
        if (pat.len == 0 or !KA.isValidMask(act)) return error.CorruptRecord;
        dst.* = .{ .pattern = try a.dupe(u8, pat), .actions = act };
        filled += 1;
    }
    return out;
}

fn freeOwnedKindRules(a: A, rules: []OwnedKindRule) void {
    for (rules) |kr| a.free(kr.pattern);
    if (rules.len != 0) a.free(rules);
}

fn cloneOwnedStrings(a: A, src: []const []const u8) ![][]u8 {
    if (src.len == 0) return &.{};
    const out = try a.alloc([]u8, src.len);
    var n: usize = 0;
    errdefer {
        for (out[0..n]) |s| a.free(s);
        a.free(out);
    }
    for (src, out) |s, *dst| {
        dst.* = try a.dupe(u8, s);
        n += 1;
    }
    return out;
}

fn freeOwnedStrings(a: A, items: [][]u8) void {
    for (items) |s| a.free(s);
    if (items.len != 0) a.free(items);
}

test "ZS-330 IamLedger enforces built-in role immutability, last-superadmin anti-lockout, and snapshot roundtrip" {
    const a = std.testing.allocator;
    var ledger = Ledger.init();
    defer ledger.deinit(a);

    const runCmd = struct {
        fn exec(alloc: A, l: *Ledger, tag: u8, payload: []const u8) !void {
            var r = codec.Reader{ .bytes = payload };
            try l.applyCommand(alloc, tag, &r);
        }
    }.exec;

    // 1. Bootstrap initial `admin` superadmin (idempotent).
    {
        var w = codec.Writer{ .allocator = a };
        defer w.deinit();
        try Ledger.writeBootstrapAdmin(&w, .{ .username = "admin", .password_hash = "$argon2id$v=19$m=19456,t=2,p=1$salt$hash1", .now_ms = 1000 });
        try runCmd(a, &ledger, 23, w.bytes.items);
        try std.testing.expectEqual(@as(usize, 1), ledger.users.count());
        try std.testing.expectEqual(@as(u64, 1), ledger.version);

        // Second bootstrap attempt is an idempotent no-op!
        var w2 = codec.Writer{ .allocator = a };
        defer w2.deinit();
        try Ledger.writeBootstrapAdmin(&w2, .{ .username = "admin2", .password_hash = "$argon2id$v=19$m=19456,t=2,p=1$salt$hash2", .now_ms = 2000 });
        try runCmd(a, &ledger, 23, w2.bytes.items);
        try std.testing.expect(!ledger.users.contains("admin2"));
        try std.testing.expectEqual(@as(u64, 1), ledger.version);
    }

    // 2. Last active superadmin CANNOT be disabled, demoted, or deleted.
    {
        var w = codec.Writer{ .allocator = a };
        defer w.deinit();
        try Ledger.writePutUser(&w, .{ .username = "admin", .enabled = false, .roles = &.{"superadmin"}, .now_ms = 3000 });
        try runCmd(a, &ledger, 26, w.bytes.items);
        try std.testing.expect(ledger.users.get("admin").?.enabled);

        var w2 = codec.Writer{ .allocator = a };
        defer w2.deinit();
        try Ledger.writePutUser(&w2, .{ .username = "admin", .enabled = true, .roles = &.{"viewer"}, .now_ms = 3001 });
        try runCmd(a, &ledger, 26, w2.bytes.items);
        try std.testing.expect(ledger.users.get("admin").?.hasRole("superadmin"));

        var wd = codec.Writer{ .allocator = a };
        defer wd.deinit();
        try Ledger.writeDeleteName(&wd, .{ .name = "admin" });
        try runCmd(a, &ledger, 27, wd.bytes.items);
        try std.testing.expect(ledger.users.contains("admin"));
    }

    // 3. Built-in role cannot be overwritten or deleted; custom role CRUD works.
    {
        var wb = codec.Writer{ .allocator = a };
        defer wb.deinit();
        try Ledger.writePutRole(&wb, .{ .name = "operator", .description = "tampered", .cluster_perms = 0, .kind_rules = &.{} });
        try runCmd(a, &ledger, 24, wb.bytes.items);
        try std.testing.expect(!ledger.roles.contains("operator"));

        var wc = codec.Writer{ .allocator = a };
        defer wc.deinit();
        try Ledger.writePutRole(&wc, .{
            .name = "log_writer",
            .description = "App log ingestion",
            .cluster_perms = CP.cluster_monitor,
            .kind_rules = &.{.{ .pattern = "logs-*", .actions = KA.read | KA.write }},
        });
        try runCmd(a, &ledger, 24, wc.bytes.items);
        try std.testing.expect(ledger.roles.contains("log_writer"));
    }

    // 4. API key creation + revocation + snapshot roundtrip.
    {
        var wk = codec.Writer{ .allocator = a };
        defer wk.deinit();
        try Ledger.writePutApiKey(&wk, .{
            .id = "k001",
            .name = "ci-bot",
            .owner = "user:admin",
            .token_sha256 = @splat(0xAA),
            .cluster_perms = CP.schema_read,
            .kind_rules = &.{.{ .pattern = "article", .actions = KA.read }},
            .created_at_ms = 5000,
            .expires_at_ms = 9000,
        });
        try runCmd(a, &ledger, 28, wk.bytes.items);
        try std.testing.expect(!ledger.api_keys.get("k001").?.revoked);

        var wr = codec.Writer{ .allocator = a };
        defer wr.deinit();
        try Ledger.writeDeleteName(&wr, .{ .name = "k001" });
        try runCmd(a, &ledger, 29, wr.bytes.items);
        try std.testing.expect(ledger.api_keys.get("k001").?.revoked);
    }

    // 5. Snapshot roundtrip preserves everything cleanly.
    var sw = codec.Writer{ .allocator = a };
    defer sw.deinit();
    try ledger.encodeSnapshot(&sw);

    var restored = Ledger.init();
    defer restored.deinit(a);
    var sr = codec.Reader{ .bytes = sw.bytes.items };
    try restored.decodeSnapshot(a, &sr);
    try sr.end();

    try std.testing.expectEqual(ledger.version, restored.version);
    try std.testing.expect(restored.users.contains("admin"));
    try std.testing.expect(restored.roles.contains("log_writer"));
    try std.testing.expect(restored.api_keys.get("k001").?.revoked);

    // 6. ZS-368: deleting a custom role strips dangling references from all users so
    //    recreating the same role name cannot silently resurrect permissions.
    {
        var wu = codec.Writer{ .allocator = a };
        defer wu.deinit();
        try Ledger.writePutUser(&wu, .{
            .username = "alice",
            .password_hash = "$argon2id$v=19$m=19456,t=2,p=1$salt$hash_alice",
            .enabled = true,
            .roles = &.{ "viewer", "log_writer" },
            .now_ms = 6000,
        });
        try runCmd(a, &ledger, 26, wu.bytes.items);
        try std.testing.expectEqual(@as(usize, 2), ledger.users.get("alice").?.roles.len);

        var wd = codec.Writer{ .allocator = a };
        defer wd.deinit();
        try Ledger.writeDeleteName(&wd, .{ .name = "log_writer" });
        try runCmd(a, &ledger, 25, wd.bytes.items);
        try std.testing.expect(!ledger.roles.contains("log_writer"));
        const alice = ledger.users.get("alice").?;
        try std.testing.expectEqual(@as(usize, 1), alice.roles.len);
        try std.testing.expect(alice.hasRole("viewer"));
        try std.testing.expect(!alice.hasRole("log_writer"));
    }
}

test "ZS-368 iam_delete_role is OOM-atomic with zero leaks across every allocation point" {
    const TestCase = struct {
        fn exec(alloc: A, l: *Ledger, tag: u8, payload: []const u8) !void {
            var r = codec.Reader{ .bytes = payload };
            try l.applyCommand(alloc, tag, &r);
        }

        fn run(a: A) !void {
            var ledger = Ledger.init();
            defer ledger.deinit(a);

            // Seed role + 3 users holding it to trigger ArrayList growth inside `applyCommand(25)`.
            var wr = codec.Writer{ .allocator = a };
            defer wr.deinit();
            try Ledger.writePutRole(&wr, .{
                .name = "temp_role",
                .description = "d",
                .cluster_perms = CP.audit_read,
                .kind_rules = &.{},
            });
            try exec(a, &ledger, 24, wr.bytes.items);

            const names = [_][]const u8{ "u1", "u2", "u3" };
            for (names) |uname| {
                var wu = codec.Writer{ .allocator = a };
                defer wu.deinit();
                try Ledger.writePutUser(&wu, .{
                    .username = uname,
                    .password_hash = "$argon2id$v=19$m=19456,t=2,p=1$salt$hash",
                    .enabled = true,
                    .roles = &.{ "viewer", "temp_role" },
                    .now_ms = 1000,
                });
                try exec(a, &ledger, 26, wu.bytes.items);
            }

            var wd = codec.Writer{ .allocator = a };
            defer wd.deinit();
            try Ledger.writeDeleteName(&wd, .{ .name = "temp_role" });
            const ver_before = ledger.version;
            if (exec(a, &ledger, 25, wd.bytes.items)) |_| {
                try std.testing.expect(!ledger.roles.contains("temp_role"));
                try std.testing.expectEqual(ver_before + 1, ledger.version);
                for (names) |uname| {
                    const u = ledger.users.get(uname).?;
                    try std.testing.expectEqual(@as(usize, 1), u.roles.len);
                    try std.testing.expect(u.hasRole("viewer"));
                }
            } else |err| {
                try std.testing.expectEqual(error.OutOfMemory, err);
                try std.testing.expect(ledger.roles.contains("temp_role"));
                try std.testing.expectEqual(ver_before, ledger.version);
                for (names) |uname| {
                    try std.testing.expect(ledger.users.get(uname).?.hasRole("temp_role"));
                }
                return err;
            }
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, TestCase.run, .{});
}
