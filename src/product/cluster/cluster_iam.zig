//! Cluster IAM / RBAC Control Plane, Argon2id Hashing, Lock-Free `IamSnapshot`
//! Projection, and Initial Superadmin Bootstrap (`ZS-330`).
//!
//! Ownership & Security Invariants (`AGENTS.md §1, §3`, `DESIGN-PLATFORM §4`):
//! - Every IAM mutation commits through Group 0 (`Meta-Raft`), synchronizes
//!   `IamSnapshot` atomically into `gw_config`, broadcasts `"SCHR"` to all peers,
//!   and sweeps live native sessions (`ingress.checkRevokedSessions()`).
//! - Passwords are ALWAYS hashed with Argon2id (PHC format, random salt); plaintext
//!   passwords and newly minted API key secrets are zeroed immediately after use.
//! - API Keys enforce strict mathematical subset checks (`cluster_perms` AND
//!   `wire.iam.isKindRulesSubset`) and NEVER grant `ClusterPerms.impersonate`.
const std = @import("std");
const A = std.mem.Allocator;
const Sha256 = std.crypto.hash.sha2.Sha256;
const argon2 = std.crypto.pwhash.argon2;
const envs = @import("../../runtime/environment.zig");
const wire = @import("../../protocol/client/root.zig");
const CP = wire.iam.ClusterPerms;
const meta_state = @import("meta_state.zig");
const iam_ledger = @import("iam_ledger.zig");
const gw_config = @import("../gateway/configuration.zig");
const native_session = @import("../gateway/native_session.zig");
const gw_output = @import("../gateway/output.zig");
const cluster_control = @import("cluster_control.zig");
const cluster_rebalance = @import("cluster_rebalance.zig");
const ClusterNode = @import("cluster_node.zig").ClusterNode;

/// OWASP-recommended Argon2id baseline (`t=2, m=19 MiB, p=1`).
pub const default_argon2_params = argon2.Params.owasp_2id;

pub fn hashPassword(a: A, io: std.Io, password: []const u8) ![]u8 {
    var out_buf: [256]u8 = undefined;
    const encoded = try argon2.strHash(password, .{
        .allocator = a,
        .params = default_argon2_params,
        .mode = .argon2id,
        .encoding = .phc,
    }, &out_buf, io);
    return a.dupe(u8, encoded);
}

pub fn verifyPassword(a: A, io: std.Io, phc_hash: []const u8, password: []const u8) bool {
    argon2.strVerify(phc_hash, password, .{ .allocator = a }, io) catch return false;
    return true;
}

fn nowEpochMs(io: std.Io) u64 {
    const ns = std.Io.Clock.real.now(io).nanoseconds;
    return if (ns > 0) @intCast(@divTrunc(ns, std.time.ns_per_ms)) else 0;
}

/// Compile a fresh immutable `*gw_config.IamSnapshot` from `self.meta.iam` whenever
/// `self.meta.iam.version != self.gw_config.iamVersion()`, swap it atomically into
/// `self.gw_config`, and trigger an immediate revocation sweep on live sessions.
pub fn syncIamFromMeta(self: *ClusterNode) void {
    const gw_cfg = self.gw_configuration;
    const cur_ver = gw_cfg.iamVersion();

    const meta_ver = blk_v: {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        break :blk_v self.meta.iam.version;
    };
    if (meta_ver == cur_ver) return;

    const snap = buildIamSnapshotFromMeta(self) catch |err| {
        std.log.warn("ClusterNode syncIamFromMeta failed (will retry on reconcile) err={s}", .{@errorName(err)});
        self.install.meta_reconcile_needed.store(true, .release);
        return;
    };
    gw_cfg.commitIamSnapshot(snap);
    if (self.ingress_ready.load(.acquire)) self.ingress.checkRevokedSessions();
}

fn buildIamSnapshotFromMeta(self: *ClusterNode) !*gw_config.IamSnapshot {
    const snap = try self.allocator.create(gw_config.IamSnapshot);
    errdefer self.allocator.destroy(snap);
    snap.* = .{
        .allocator = self.allocator,
        .version = 0,
        .storage = .init(self.allocator),
    };
    errdefer snap.storage.deinit();
    const aa = snap.storage.allocator();

    self.raft_lock.lockUncancelable(self.io);
    defer self.raft_lock.unlock(self.io);

    snap.version = self.meta.iam.version;

    // 1. Compile enabled users with flattened effective `(cluster_perms, kind_rules)`.
    var uit = self.meta.iam.users.valueIterator();
    while (uit.next()) |u| {
        if (!u.enabled) continue;
        const uname = try aa.dupe(u8, u.username);
        const pname = try std.fmt.allocPrint(aa, "user:{s}", .{u.username});
        const phash = try aa.dupe(u8, u.password_hash);
        const roles = try aa.alloc([]const u8, u.roles.len);
        for (u.roles, roles) |r, *dst| dst.* = try aa.dupe(u8, r);
        const eff = try self.meta.iam.resolveRolesEffective(aa, roles);
        try snap.users.put(aa, uname, .{
            .username = uname,
            .principal_name = pname,
            .password_hash = phash,
            .principal_type = u.principal_type,
            .roles = roles,
            .cluster_perms = eff.cluster_perms,
            .kind_rules = eff.kind_rules,
        });
    }

    // 2. Compile active (non-revoked) API keys.
    var active_keys: std.ArrayList(gw_config.CompiledApiKey) = .empty;
    var kit = self.meta.iam.api_keys.valueIterator();
    while (kit.next()) |k| {
        if (k.revoked) continue;
        const rules = try aa.alloc(wire.iam.KindRule, k.kind_rules.len);
        for (k.kind_rules, rules) |kr, *dst| {
            dst.* = .{ .pattern = try aa.dupe(u8, kr.pattern), .actions = kr.actions };
        }
        try active_keys.append(aa, .{
            .id = try aa.dupe(u8, k.id),
            .principal_name = try std.fmt.allocPrint(aa, "apikey:{s}", .{k.id}),
            .token_sha256 = k.token_sha256,
            .cluster_perms = k.cluster_perms,
            .kind_rules = rules,
            .expires_at_ms = k.expires_at_ms,
        });
    }
    snap.api_keys = active_keys.items;
    return snap;
}

/// Idempotently bootstrap the initial `admin` (`superadmin`) account when the IAM
/// user table is empty. Uses `explicit_password` if provided, or generates a secure
/// random 24-char password and writes it once to `out_generated` (or `stderr`).
pub fn bootstrapInitialAdmin(
    self: *ClusterNode,
    explicit_password: ?[]const u8,
    generated_buf: ?*[24]u8,
) !bool {
    cluster_control.syncMetaFromLeader(self);
    const already_has_users = blk: {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        break :blk self.meta.iam.users.count() != 0;
    };
    if (already_has_users) {
        syncIamFromMeta(self);
        return false;
    }

    var rand_pw: [24]u8 = undefined;
    defer std.crypto.secureZero(u8, &rand_pw);
    const pw: []const u8 = if (explicit_password) |ep| blk_e: {
        if (ep.len < 8 or ep.len > wire.iam.max_password_len) return error.InvalidIamRequest;
        break :blk_e ep;
    } else blk_r: {
        const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
        var raw: [24]u8 = undefined;
        defer std.crypto.secureZero(u8, &raw);
        try self.io.randomSecure(&raw);
        for (raw, 0..) |b, i| rand_pw[i] = alphabet[b % alphabet.len];
        if (generated_buf) |gb| gb.* = rand_pw;
        break :blk_r &rand_pw;
    };

    const phc = try hashPassword(self.allocator, self.io, pw);
    defer {
        std.crypto.secureZero(u8, phc);
        self.allocator.free(phc);
    }

    const cmd = try meta_state.encodeCommand(self.allocator, .{ .iam_bootstrap_admin = .{
        .username = "admin",
        .password_hash = phc,
        .now_ms = nowEpochMs(self.io),
    } });
    defer cmd.release();
    try cluster_control.submitToMetaLeader(self, cmd, 10 * std.time.ns_per_s);
    cluster_control.syncMetaFromLeader(self);
    syncIamFromMeta(self);
    cluster_control.saveMetaCheckpointBestEffort(self);
    cluster_rebalance.broadcastMetaSync(self);

    // Return `true` ONLY if THIS node's `phc` won the initial `admin` bootstrap race
    // (prevents 3-node simultaneous boots with auto-generated passwords from printing unused secrets).
    const won = blk_w: {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        const u = self.meta.iam.users.get("admin") orelse break :blk_w false;
        break :blk_w std.mem.eql(u8, u.password_hash, phc);
    };
    return won;
}

/// Reset (or create) an enabled `superadmin` user password in `Meta-Raft` (`admin-reset-password` CLI).
pub fn forceResetAdminPassword(self: *ClusterNode, username: []const u8, new_password: []const u8) !void {
    try wire.iam.validateIdentifier(username);
    if (new_password.len < 8 or new_password.len > wire.iam.max_password_len) return error.InvalidIamRequest;
    const phc = try hashPassword(self.allocator, self.io, new_password);
    defer {
        std.crypto.secureZero(u8, phc);
        self.allocator.free(phc);
    }
    const roles = [_][]const u8{"superadmin"};
    const cmd = try meta_state.encodeCommand(self.allocator, .{ .iam_put_user = .{
        .username = username,
        .password_hash = phc,
        .enabled = true,
        .roles = &roles,
        .principal_type = .user,
        .now_ms = nowEpochMs(self.io),
    } });
    defer cmd.release();
    try cluster_control.submitToMetaLeader(self, cmd, 10 * std.time.ns_per_s);
    cluster_control.syncMetaFromLeader(self);
    syncIamFromMeta(self);
    cluster_control.saveMetaCheckpointBestEffort(self);
    cluster_rebalance.broadcastMetaSync(self);
}

// ============================================================================
// Native Protocol IAM RPC Dispatch (methods 39..49)
// ============================================================================

pub fn handleIamRpc(
    self: *ClusterNode,
    out_env: *envs.Environment,
    call: *const native_session.RequestContext,
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    return switch (call.method) {
        .iam_authenticate => handleAuthenticate(self, out_env, call, limits),
        .iam_whoami => handleWhoami(self, out_env, call, limits),
        .iam_list_roles => handleListRoles(self, out_env, call, limits),
        .iam_put_role => handlePutRole(self, out_env, call, limits),
        .iam_delete_role => handleDeleteRole(self, out_env, call, limits),
        .iam_list_users => handleListUsers(self, out_env, call, limits),
        .iam_put_user => handlePutUser(self, out_env, call, limits),
        .iam_delete_user => handleDeleteUser(self, out_env, call, limits),
        .iam_list_api_keys => handleListApiKeys(self, out_env, call, limits),
        .iam_create_api_key => handleCreateApiKey(self, out_env, call, limits),
        .iam_revoke_api_key => handleRevokeApiKey(self, out_env, call, limits),
        else => error.UnsupportedMethod,
    };
}

fn principalToWire(aa: A, p: gw_config.Principal) !wire.iam.PrincipalInfo {
    return .{
        .principal = try aa.dupe(u8, p.client),
        .principal_type = p.principal_type,
        .roles = p.roles,
        .cluster_perms = p.effectiveClusterPerms(),
        .kind_rules = try p.materializeKindRules(aa),
        .expires_at_ms = p.expires_at_ms,
    };
}

fn handleAuthenticate(
    self: *ClusterNode,
    out_env: *envs.Environment,
    call: *const native_session.RequestContext,
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    // Only trusted service/superadmin sessions with `impersonate` may invoke credential verification.
    if (!call.principal.canImpersonate()) return error.Forbidden;
    const input = try wire.iam.AuthInput.read(call.input, self.domain);
    cluster_control.syncMetaFromLeader(self);
    syncIamFromMeta(self);

    const gw_cfg = self.gw_configuration;
    const view = gw_cfg.retainAuthView();
    defer view.release();

    var arena = std.heap.ArenaAllocator.init(self.allocator);
    defer arena.deinit();
    const aa = arena.allocator();

    switch (input.kind) {
        .password => {
            const u = view.iam.users.get(input.username) orelse {
                self.audit.record(.{
                    .event = .auth_failed,
                    .outcome = .denied,
                    .principal = input.username,
                    .method = "iam_authenticate",
                    .detail = "unknown_or_disabled_user",
                });
                return gw_output.Encoded.iamAuth(out_env, .{ .authenticated = false }, limits);
            };
            if (!verifyPassword(self.allocator, self.io, u.password_hash, input.secret)) {
                self.audit.record(.{
                    .event = .auth_failed,
                    .outcome = .denied,
                    .principal = u.principal_name,
                    .method = "iam_authenticate",
                    .detail = "invalid_password",
                });
                return gw_output.Encoded.iamAuth(out_env, .{ .authenticated = false }, limits);
            }
            const info = try principalToWire(aa, u.toPrincipal());
            return gw_output.Encoded.iamAuth(out_env, .{ .authenticated = true, .principal = info }, limits);
        },
        .api_key => {
            var digest: [32]u8 = undefined;
            Sha256.hash(input.secret, &digest, .{});
            const p = view.iam.lookupApiKeyByDigest(digest, nowEpochMs(self.io)) orelse {
                self.audit.record(.{
                    .event = .auth_failed,
                    .outcome = .denied,
                    .method = "iam_authenticate",
                    .detail = "invalid_or_revoked_api_key",
                });
                return gw_output.Encoded.iamAuth(out_env, .{ .authenticated = false }, limits);
            };
            const info = try principalToWire(aa, p);
            return gw_output.Encoded.iamAuth(out_env, .{ .authenticated = true, .principal = info }, limits);
        },
    }
}

fn handleWhoami(
    self: *ClusterNode,
    out_env: *envs.Environment,
    call: *const native_session.RequestContext,
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    _ = try wire.iam.DomainInput.read(call.input, self.domain);
    var arena = std.heap.ArenaAllocator.init(self.allocator);
    defer arena.deinit();
    const info = try principalToWire(arena.allocator(), call.principal);
    return gw_output.Encoded.iamPrincipal(out_env, info, limits);
}

fn handleListRoles(
    self: *ClusterNode,
    out_env: *envs.Environment,
    call: *const native_session.RequestContext,
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    if (!call.principal.allowsCluster(CP.cluster_security)) return error.Forbidden;
    _ = try wire.iam.DomainInput.read(call.input, self.domain);
    cluster_control.syncMetaFromLeader(self);

    var arena = std.heap.ArenaAllocator.init(self.allocator);
    defer arena.deinit();
    const aa = arena.allocator();

    var list: std.ArrayList(wire.iam.RoleView) = .empty;
    for (iam_ledger.builtin_roles) |br| {
        try list.append(aa, br);
    }
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        var it = self.meta.iam.roles.valueIterator();
        while (it.next()) |rec| {
            const rules = try aa.alloc(wire.iam.KindRule, rec.kind_rules.len);
            for (rec.kind_rules, rules) |kr, *dst| {
                dst.* = .{ .pattern = try aa.dupe(u8, kr.pattern), .actions = kr.actions };
            }
            try list.append(aa, .{
                .name = try aa.dupe(u8, rec.name),
                .builtin = false,
                .description = try aa.dupe(u8, rec.description),
                .cluster_perms = rec.cluster_perms,
                .kind_rules = rules,
            });
        }
    }
    std.mem.sort(wire.iam.RoleView, list.items, {}, struct {
        fn less(_: void, x: wire.iam.RoleView, y: wire.iam.RoleView) bool {
            if (x.builtin != y.builtin) return x.builtin;
            return std.mem.order(u8, x.name, y.name) == .lt;
        }
    }.less);
    return gw_output.Encoded.iamRoleList(out_env, .{ .roles = list.items }, limits);
}

const superadmin_mask: u32 = CP.all_cluster | CP.impersonate;

fn isSuperadminPrincipal(p: gw_config.Principal) bool {
    return p.allowsCluster(superadmin_mask);
}

fn ownedRulesToWire(aa: A, src: []const iam_ledger.OwnedKindRule) ![]wire.iam.KindRule {
    if (src.len == 0) return &.{};
    const out = try aa.alloc(wire.iam.KindRule, src.len);
    for (src, out) |r, *dst| {
        dst.* = .{ .pattern = r.pattern, .actions = r.actions };
    }
    return out;
}

/// Single mathematical anti-escalation invariant shared by role CRUD, user CRUD,
/// and API key minting: every cluster bit and data-plane `(kind, action)` granted
/// or modified must be a subset of what `caller` itself possesses.
fn assertPermissionsSubsetOfCaller(
    aa: A,
    caller: gw_config.Principal,
    target_cp: u32,
    target_rules: []const wire.iam.KindRule,
) !void {
    const caller_cp = caller.effectiveClusterPerms();
    if ((target_cp & ~caller_cp) != 0) return error.PrivilegeEscalation;
    const caller_rules = try caller.materializeKindRules(aa);
    if (!wire.iam.isKindRulesSubset(target_rules, caller_rules)) return error.PrivilegeEscalation;
}

fn assertNonSuperadminTargetAllowed(
    aa: A,
    caller: gw_config.Principal,
    target_cp: u32,
    target_rules: []const wire.iam.KindRule,
) !void {
    if ((target_cp & CP.impersonate) != 0 or (target_cp & CP.all_cluster) == CP.all_cluster) {
        return error.PrivilegeEscalation;
    }
    try assertPermissionsSubsetOfCaller(aa, caller, target_cp, target_rules);
}

fn resolveUserEffectiveWithRoleOverride(
    ledger: *const iam_ledger.Ledger,
    aa: A,
    role_names: []const []const u8,
    override_name: []const u8,
    override_cp: u32,
    override_rules: []const wire.iam.KindRule,
) !struct { cluster_perms: u32, kind_rules: []wire.iam.KindRule } {
    var cperms: u32 = 0;
    var rules: std.ArrayList(wire.iam.KindRule) = .empty;
    for (role_names) |rn| {
        if (std.mem.eql(u8, rn, override_name)) {
            cperms |= override_cp;
            for (override_rules) |kr| try rules.append(aa, kr);
        } else if (iam_ledger.findBuiltinRole(rn)) |br| {
            cperms |= br.cluster_perms;
            for (br.kind_rules) |kr| try rules.append(aa, kr);
        } else if (ledger.roles.get(rn)) |cr| {
            cperms |= cr.cluster_perms;
            for (cr.kind_rules) |kr| try rules.append(aa, .{ .pattern = kr.pattern, .actions = kr.actions });
        }
    }
    return .{ .cluster_perms = cperms, .kind_rules = rules.items };
}

fn rolesSliceEql(a: []const []const u8, b: []const []const u8) bool {
    if (a.len != b.len) return false;
    for (a, b) |x, y| {
        if (!std.mem.eql(u8, x, y)) return false;
    }
    return true;
}

fn handlePutRole(
    self: *ClusterNode,
    out_env: *envs.Environment,
    call: *const native_session.RequestContext,
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    if (!call.principal.allowsCluster(CP.cluster_security)) return error.Forbidden;
    var arena = std.heap.ArenaAllocator.init(self.allocator);
    defer arena.deinit();
    const aa = arena.allocator();
    const input = try wire.iam.PutRoleInput.read(aa, call.input, self.domain);
    if (iam_ledger.isBuiltinRole(input.name)) return error.BuiltinRoleImmutable;

    const caller_is_super = isSuperadminPrincipal(call.principal);
    if (!caller_is_super) {
        try assertNonSuperadminTargetAllowed(aa, call.principal, input.cluster_perms, input.kind_rules);
        if (!cluster_control.syncMetaFromLeaderChecked(self)) return error.ShardUnavailable;
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);

        // Existing role modification: caller must dominate the prior role definition too.
        if (self.meta.iam.roles.get(input.name)) |old_role| {
            const old_rules = try ownedRulesToWire(aa, old_role.kind_rules);
            try assertNonSuperadminTargetAllowed(aa, call.principal, old_role.cluster_perms, old_rules);
        }

        // Check every user referencing `input.name` unconditionally (including any legacy
        // dangling role reference from pre-ZS-368 snapshots) so recreating or editing a role
        // can never push any user above caller's bounds or synthesize superadmin.
        var uit = self.meta.iam.users.valueIterator();
        while (uit.next()) |u| {
            if (!u.hasRole(input.name)) continue;
            if (u.hasRole("superadmin")) return error.PrivilegeEscalation;
            const proj = try resolveUserEffectiveWithRoleOverride(
                &self.meta.iam,
                aa,
                u.roles,
                input.name,
                input.cluster_perms,
                input.kind_rules,
            );
            try assertNonSuperadminTargetAllowed(aa, call.principal, proj.cluster_perms, proj.kind_rules);
        }
    }

    const cmd = try meta_state.encodeCommand(self.allocator, .{ .iam_put_role = .{
        .name = input.name,
        .description = input.description,
        .cluster_perms = input.cluster_perms,
        .kind_rules = input.kind_rules,
    } });
    defer cmd.release();
    try cluster_control.submitToMetaLeader(self, cmd, 10 * std.time.ns_per_s);
    cluster_control.syncMetaFromLeader(self);
    syncIamFromMeta(self);
    cluster_control.saveMetaCheckpointBestEffort(self);
    cluster_rebalance.broadcastMetaSync(self);

    return gw_output.Encoded.iamRole(out_env, .{
        .name = input.name,
        .builtin = false,
        .description = input.description,
        .cluster_perms = input.cluster_perms,
        .kind_rules = input.kind_rules,
    }, limits);
}

fn handleDeleteRole(
    self: *ClusterNode,
    out_env: *envs.Environment,
    call: *const native_session.RequestContext,
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    if (!call.principal.allowsCluster(CP.cluster_security)) return error.Forbidden;
    const input = try wire.iam.DeleteNameInput.read(call.input, self.domain);
    if (iam_ledger.isBuiltinRole(input.name)) return error.BuiltinRoleImmutable;

    if (!cluster_control.syncMetaFromLeaderChecked(self)) return error.ShardUnavailable;
    {
        var arena = std.heap.ArenaAllocator.init(self.allocator);
        defer arena.deinit();
        const aa = arena.allocator();
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        const rec = self.meta.iam.roles.get(input.name) orelse {
            return gw_output.Encoded.iamDelete(out_env, .{ .deleted = false, .name = input.name }, limits);
        };
        if (!isSuperadminPrincipal(call.principal)) {
            const rec_rules = try ownedRulesToWire(aa, rec.kind_rules);
            try assertNonSuperadminTargetAllowed(aa, call.principal, rec.cluster_perms, rec_rules);
        }
    }

    const cmd = try meta_state.encodeCommand(self.allocator, .{ .iam_delete_role = .{ .name = input.name } });
    defer cmd.release();
    try cluster_control.submitToMetaLeader(self, cmd, 10 * std.time.ns_per_s);
    cluster_control.syncMetaFromLeader(self);
    syncIamFromMeta(self);
    cluster_control.saveMetaCheckpointBestEffort(self);
    cluster_rebalance.broadcastMetaSync(self);

    return gw_output.Encoded.iamDelete(out_env, .{ .deleted = true, .name = input.name }, limits);
}

fn handleListUsers(
    self: *ClusterNode,
    out_env: *envs.Environment,
    call: *const native_session.RequestContext,
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    if (!call.principal.allowsCluster(CP.cluster_security)) return error.Forbidden;
    _ = try wire.iam.DomainInput.read(call.input, self.domain);
    cluster_control.syncMetaFromLeader(self);

    var arena = std.heap.ArenaAllocator.init(self.allocator);
    defer arena.deinit();
    const aa = arena.allocator();

    var list: std.ArrayList(wire.iam.UserView) = .empty;
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        var it = self.meta.iam.users.valueIterator();
        while (it.next()) |u| {
            const roles = try aa.alloc([]const u8, u.roles.len);
            for (u.roles, roles) |rn, *dst| dst.* = try aa.dupe(u8, rn);
            try list.append(aa, .{
                .username = try aa.dupe(u8, u.username),
                .enabled = u.enabled,
                .roles = roles,
                .principal_type = u.principal_type,
                .created_at_ms = u.created_at_ms,
                .updated_at_ms = u.updated_at_ms,
            });
        }
    }
    std.mem.sort(wire.iam.UserView, list.items, {}, struct {
        fn less(_: void, x: wire.iam.UserView, y: wire.iam.UserView) bool {
            return std.mem.order(u8, x.username, y.username) == .lt;
        }
    }.less);
    return gw_output.Encoded.iamUserList(out_env, .{ .users = list.items }, limits);
}

fn validatePutUserLocked(
    self: *ClusterNode,
    aa: A,
    caller: gw_config.Principal,
    input: wire.iam.PutUserInput,
) !void {
    const caller_is_super = isSuperadminPrincipal(caller);
    for (input.roles) |rn| {
        if (!self.meta.iam.roleExists(rn)) return error.UnknownRole;
        if (std.mem.eql(u8, rn, "superadmin") and !caller_is_super) {
            return error.PrivilegeEscalation;
        }
    }
    if (!caller_is_super) {
        const target_eff = try self.meta.iam.resolveRolesEffective(aa, input.roles);
        try assertNonSuperadminTargetAllowed(aa, caller, target_eff.cluster_perms, target_eff.kind_rules);
    }
    const existing = self.meta.iam.users.get(input.username);
    if (existing) |eu| {
        if (!caller_is_super) {
            if (eu.hasRole("superadmin")) return error.PrivilegeEscalation;
            const ex_eff = try self.meta.iam.resolveRolesEffective(aa, eu.roles);
            try assertNonSuperadminTargetAllowed(aa, caller, ex_eff.cluster_perms, ex_eff.kind_rules);
        }
    } else if (input.password == null) {
        return error.PasswordRequired;
    }
    if (self.meta.iam.wouldLockOutLastSuperadmin(input.username, input.enabled, input.roles)) {
        return error.LastSuperadminProtected;
    }
}

fn handlePutUser(
    self: *ClusterNode,
    out_env: *envs.Environment,
    call: *const native_session.RequestContext,
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    if (!call.principal.allowsCluster(CP.cluster_security)) return error.Forbidden;
    var arena = std.heap.ArenaAllocator.init(self.allocator);
    defer arena.deinit();
    const aa = arena.allocator();
    const input = try wire.iam.PutUserInput.read(aa, call.input, self.domain);

    if (!cluster_control.syncMetaFromLeaderChecked(self)) return error.ShardUnavailable;
    // Validate referenced roles, caller-subset anti-escalation, password presence, and anti-lockout.
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        try validatePutUserLocked(self, aa, call.principal, input);
    }

    var hashed_opt: ?[]u8 = null;
    defer if (hashed_opt) |h| {
        std.crypto.secureZero(u8, h);
        self.allocator.free(h);
    };
    if (input.password) |pw| {
        hashed_opt = try hashPassword(self.allocator, self.io, pw);
        // Re-validate after ~100ms Argon2id hashing to close the TOCTOU window if the target
        // user or assigned roles were concurrently promoted while `raft_lock` was released.
        if (!cluster_control.syncMetaFromLeaderChecked(self)) return error.ShardUnavailable;
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        try validatePutUserLocked(self, aa, call.principal, input);
    }

    const now_ms = nowEpochMs(self.io);
    const cmd = try meta_state.encodeCommand(self.allocator, .{ .iam_put_user = .{
        .username = input.username,
        .password_hash = hashed_opt,
        .enabled = input.enabled,
        .roles = input.roles,
        .principal_type = input.principal_type,
        .now_ms = now_ms,
    } });
    defer cmd.release();
    try cluster_control.submitToMetaLeader(self, cmd, 10 * std.time.ns_per_s);
    cluster_control.syncMetaFromLeader(self);
    syncIamFromMeta(self);
    cluster_control.saveMetaCheckpointBestEffort(self);
    cluster_rebalance.broadcastMetaSync(self);

    const view: wire.iam.UserView = blk_v: {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        const u = self.meta.iam.users.get(input.username) orelse return error.InvalidIamRequest;
        if (u.enabled != input.enabled or !rolesSliceEql(u.roles, input.roles)) return error.LastSuperadminProtected;
        const roles = try aa.alloc([]const u8, u.roles.len);
        for (u.roles, roles) |rn, *dst| dst.* = try aa.dupe(u8, rn);
        break :blk_v .{
            .username = try aa.dupe(u8, u.username),
            .enabled = u.enabled,
            .roles = roles,
            .principal_type = u.principal_type,
            .created_at_ms = u.created_at_ms,
            .updated_at_ms = u.updated_at_ms,
        };
    };
    return gw_output.Encoded.iamUser(out_env, view, limits);
}

fn handleDeleteUser(
    self: *ClusterNode,
    out_env: *envs.Environment,
    call: *const native_session.RequestContext,
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    if (!call.principal.allowsCluster(CP.cluster_security)) return error.Forbidden;
    const input = try wire.iam.DeleteNameInput.read(call.input, self.domain);
    if (!cluster_control.syncMetaFromLeaderChecked(self)) return error.ShardUnavailable;
    {
        var arena = std.heap.ArenaAllocator.init(self.allocator);
        defer arena.deinit();
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        const u = self.meta.iam.users.get(input.name) orelse {
            return gw_output.Encoded.iamDelete(out_env, .{ .deleted = false, .name = input.name }, limits);
        };
        if (!isSuperadminPrincipal(call.principal)) {
            if (u.hasRole("superadmin")) return error.PrivilegeEscalation;
            const ex_eff = try self.meta.iam.resolveRolesEffective(arena.allocator(), u.roles);
            try assertNonSuperadminTargetAllowed(arena.allocator(), call.principal, ex_eff.cluster_perms, ex_eff.kind_rules);
        }
        if (self.meta.iam.wouldLockOutLastSuperadmin(input.name, false, &.{})) {
            return error.LastSuperadminProtected;
        }
    }

    const cmd = try meta_state.encodeCommand(self.allocator, .{ .iam_delete_user = .{ .name = input.name } });
    defer cmd.release();
    try cluster_control.submitToMetaLeader(self, cmd, 10 * std.time.ns_per_s);
    cluster_control.syncMetaFromLeader(self);
    const still_exists = blk_chk: {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        break :blk_chk self.meta.iam.users.contains(input.name);
    };
    if (still_exists) return error.LastSuperadminProtected;
    syncIamFromMeta(self);
    cluster_control.saveMetaCheckpointBestEffort(self);
    cluster_rebalance.broadcastMetaSync(self);

    return gw_output.Encoded.iamDelete(out_env, .{ .deleted = true, .name = input.name }, limits);
}

fn handleListApiKeys(
    self: *ClusterNode,
    out_env: *envs.Environment,
    call: *const native_session.RequestContext,
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    _ = try wire.iam.DomainInput.read(call.input, self.domain);
    cluster_control.syncMetaFromLeader(self);
    const can_view_all = call.principal.allowsCluster(CP.cluster_security);

    var arena = std.heap.ArenaAllocator.init(self.allocator);
    defer arena.deinit();
    const aa = arena.allocator();

    var list: std.ArrayList(wire.iam.ApiKeyView) = .empty;
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        var it = self.meta.iam.api_keys.valueIterator();
        while (it.next()) |k| {
            if (!can_view_all and !std.mem.eql(u8, k.owner, call.principal.client)) continue;
            const rules = try aa.alloc(wire.iam.KindRule, k.kind_rules.len);
            for (k.kind_rules, rules) |kr, *dst| {
                dst.* = .{ .pattern = try aa.dupe(u8, kr.pattern), .actions = kr.actions };
            }
            try list.append(aa, .{
                .id = try aa.dupe(u8, k.id),
                .name = try aa.dupe(u8, k.name),
                .owner = try aa.dupe(u8, k.owner),
                .cluster_perms = k.cluster_perms,
                .kind_rules = rules,
                .created_at_ms = k.created_at_ms,
                .expires_at_ms = k.expires_at_ms,
                .revoked = k.revoked,
            });
        }
    }
    std.mem.sort(wire.iam.ApiKeyView, list.items, {}, struct {
        fn less(_: void, x: wire.iam.ApiKeyView, y: wire.iam.ApiKeyView) bool {
            if (x.created_at_ms != y.created_at_ms) return x.created_at_ms < y.created_at_ms;
            return std.mem.order(u8, x.id, y.id) == .lt;
        }
    }.less);
    return gw_output.Encoded.iamApiKeyList(out_env, .{ .api_keys = list.items }, limits);
}

fn handleCreateApiKey(
    self: *ClusterNode,
    out_env: *envs.Environment,
    call: *const native_session.RequestContext,
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    var arena = std.heap.ArenaAllocator.init(self.allocator);
    defer arena.deinit();
    const aa = arena.allocator();
    const input = try wire.iam.CreateApiKeyInput.read(aa, call.input, self.domain);

    // 1. Disallow API Keys from self-minting new keys (prevents TTL laundering & revocation evasion),
    //    and enforce strict mathematical subset invariant (`cluster_perms` + `kind_rules`, never `impersonate`).
    if (call.principal.principal_type == .api_key) return error.Forbidden;
    if ((input.cluster_perms & CP.impersonate) != 0) return error.PrivilegeEscalation;
    try assertPermissionsSubsetOfCaller(aa, call.principal, input.cluster_perms, input.kind_rules);

    // 2. Generate cryptographically random 128-bit ID + 128-bit secret `brn_<32-hex-id>_<32-hex-secret>`
    //    and verify the committed digest in `Meta-Raft` (retrying on theoretical ID collision).
    const hex_chars = "0123456789abcdef";
    var id_buf: [32]u8 = undefined;
    var full_secret: [4 + 32 + 1 + 32]u8 = undefined;
    defer std.crypto.secureZero(u8, &full_secret);

    const now_ms = nowEpochMs(self.io);
    var expires_ms: u64 = if (input.ttl_ms != 0) std.math.add(u64, now_ms, input.ttl_ms) catch std.math.maxInt(u64) else 0;
    if (call.principal.expires_at_ms != 0) {
        if (expires_ms == 0 or expires_ms > call.principal.expires_at_ms) {
            expires_ms = call.principal.expires_at_ms;
        }
    }

    var committed = false;
    for (0..3) |_| {
        var rand_bytes: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &rand_bytes);
        try self.io.randomSecure(&rand_bytes);
        for (rand_bytes[0..16], 0..) |b, i| {
            id_buf[i * 2] = hex_chars[b >> 4];
            id_buf[i * 2 + 1] = hex_chars[b & 0x0F];
        }
        var sec_hex: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &sec_hex);
        for (rand_bytes[16..32], 0..) |b, i| {
            sec_hex[i * 2] = hex_chars[b >> 4];
            sec_hex[i * 2 + 1] = hex_chars[b & 0x0F];
        }
        @memcpy(full_secret[0..4], "brn_");
        @memcpy(full_secret[4..36], &id_buf);
        full_secret[36] = '_';
        @memcpy(full_secret[37..69], &sec_hex);

        var digest: [32]u8 = undefined;
        Sha256.hash(&full_secret, &digest, .{});

        const cmd = try meta_state.encodeCommand(self.allocator, .{ .iam_put_api_key = .{
            .id = &id_buf,
            .name = input.name,
            .owner = call.principal.client,
            .token_sha256 = digest,
            .cluster_perms = input.cluster_perms,
            .kind_rules = input.kind_rules,
            .created_at_ms = now_ms,
            .expires_at_ms = expires_ms,
        } });
        defer cmd.release();
        try cluster_control.submitToMetaLeader(self, cmd, 10 * std.time.ns_per_s);
        cluster_control.syncMetaFromLeader(self);

        const verified = blk_v: {
            self.raft_lock.lockUncancelable(self.io);
            defer self.raft_lock.unlock(self.io);
            const rec = self.meta.iam.api_keys.get(&id_buf) orelse break :blk_v false;
            break :blk_v std.mem.eql(u8, &rec.token_sha256, &digest);
        };
        if (verified) {
            committed = true;
            break;
        }
    }
    if (!committed) return error.InvalidIamRequest;
    syncIamFromMeta(self);
    cluster_control.saveMetaCheckpointBestEffort(self);
    cluster_rebalance.broadcastMetaSync(self);

    return gw_output.Encoded.iamCreateApiKey(out_env, .{
        .api_key = .{
            .id = &id_buf,
            .name = input.name,
            .owner = call.principal.client,
            .cluster_perms = input.cluster_perms,
            .kind_rules = input.kind_rules,
            .created_at_ms = now_ms,
            .expires_at_ms = expires_ms,
            .revoked = false,
        },
        .secret = &full_secret,
    }, limits);
}

fn handleRevokeApiKey(
    self: *ClusterNode,
    out_env: *envs.Environment,
    call: *const native_session.RequestContext,
    limits: gw_output.Limits,
) !*gw_output.Encoded {
    const input = try wire.iam.DeleteNameInput.read(call.input, self.domain);
    if (!cluster_control.syncMetaFromLeaderChecked(self)) return error.ShardUnavailable;

    const can_manage_all = call.principal.allowsCluster(CP.cluster_security);
    {
        self.raft_lock.lockUncancelable(self.io);
        defer self.raft_lock.unlock(self.io);
        const rec = self.meta.iam.api_keys.get(input.name) orelse {
            return gw_output.Encoded.iamDelete(out_env, .{ .deleted = false, .name = input.name }, limits);
        };
        if (!can_manage_all and !std.mem.eql(u8, rec.owner, call.principal.client)) {
            return error.Forbidden;
        }
    }

    const cmd = try meta_state.encodeCommand(self.allocator, .{ .iam_revoke_api_key = .{ .name = input.name } });
    defer cmd.release();
    try cluster_control.submitToMetaLeader(self, cmd, 10 * std.time.ns_per_s);
    cluster_control.syncMetaFromLeader(self);
    syncIamFromMeta(self);
    cluster_control.saveMetaCheckpointBestEffort(self);
    cluster_rebalance.broadcastMetaSync(self);

    return gw_output.Encoded.iamDelete(out_env, .{ .deleted = true, .name = input.name }, limits);
}

test "ZS-330 Argon2id PHC password hash and verification roundtrip" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const h = try hashPassword(a, io, "CorrectHorseBattery99!");
    defer a.free(h);
    try std.testing.expect(std.mem.startsWith(u8, h, "$argon2id$"));
    try std.testing.expect(verifyPassword(a, io, h, "CorrectHorseBattery99!"));
    try std.testing.expect(!verifyPassword(a, io, h, "WrongPassword99!"));
}
