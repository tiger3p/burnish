//! Validated deployment configuration with granular RBAC and atomic refcounted
//! credential snapshots (`ZS-289`).
//!
//! Ownership contract:
//! - Static route/plan storage lives on `Configuration` for its full lifetime.
//! - Live credentials live in immutable refcounted `CredentialSnapshot` objects
//!   swapped atomically under `cred_lock` so zero-downtime token rotation and
//!   revocation never invalidate borrowed `Principal` slices on active calls.
const std = @import("std");
const envs = @import("../../runtime/environment.zig");
const wire = @import("../../protocol/client/root.zig");
const CP = wire.iam.ClusterPerms;
const KA = wire.iam.KindActions;

pub const Action = enum {
    read,
    write,
    admin,
};

/// Granular RBAC capability set. Every flag defaults to `false` (strict least
/// privilege) so an explicit JSON `"permissions": {"read": true}` never grants
/// write or admin capabilities implicitly.
pub const Permissions = struct {
    read: bool = false,
    write: bool = false,
    admin: bool = false,

    pub const read_only: Permissions = .{ .read = true, .write = false, .admin = false };
    pub const read_write: Permissions = .{ .read = true, .write = true, .admin = false };
    pub const write_only: Permissions = .{ .read = false, .write = true, .admin = false };
    pub const admin_all: Permissions = .{ .read = true, .write = true, .admin = true };
    pub const admin_only: Permissions = .{ .read = false, .write = false, .admin = true };
};

/// Authenticated identity borrowed from a retained `CredentialSnapshot` or `IamSnapshot`
/// (or static test slice).
pub const Principal = struct {
    management: bool = false,
    permissions: Permissions = Permissions.read_write,
    client: []const u8,
    kinds: ?[]const []const u8,
    /// Orthogonal 7-bit cluster permissions + `impersonate` (`null` = derived from legacy `permissions`/`kinds`).
    cluster_perms: ?u32 = null,
    /// Kind-scoped data action rules (`null` = legacy `permissions`/`kinds` evaluation).
    kind_rules: ?[]const wire.iam.KindRule = null,
    principal_type: wire.iam.PrincipalType = .static,
    roles: []const []const u8 = &.{},
    expires_at_ms: u64 = 0,

    pub fn effectiveClusterPerms(self: Principal) u32 {
        if (self.cluster_perms) |cp| return cp;
        if ((self.permissions.admin or self.management) and self.kinds == null) {
            return CP.all_valid;
        }
        return 0;
    }

    pub fn allowsCluster(self: Principal, required_bits: u32) bool {
        return (self.effectiveClusterPerms() & required_bits) == required_bits;
    }

    pub fn canImpersonate(self: Principal) bool {
        return self.allowsCluster(CP.impersonate);
    }

    pub fn allowsAnyDataAction(self: Principal, action_bit: u8) bool {
        if (self.kind_rules) |rules| {
            for (rules) |r| {
                if ((r.actions & action_bit) == action_bit) return true;
            }
            return false;
        }
        if ((action_bit & KA.read) != 0 and !self.permissions.read) return false;
        if ((action_bit & (KA.write | KA.delete)) != 0 and !self.permissions.write) return false;
        if ((action_bit & KA.by_query) != 0 and (!self.permissions.read or !self.permissions.write)) return false;
        return true;
    }

    pub fn allowsData(self: Principal, action_bit: u8, kind: []const u8) bool {
        if (self.kind_rules) |rules| {
            return (wire.iam.effectiveKindActions(rules, kind) & action_bit) == action_bit;
        }
        if (!self.permitsKind(kind)) return false;
        if ((action_bit & KA.read) != 0 and !self.permissions.read) return false;
        if ((action_bit & (KA.write | KA.delete)) != 0 and !self.permissions.write) return false;
        if ((action_bit & KA.by_query) != 0 and (!self.permissions.read or !self.permissions.write)) return false;
        return true;
    }

    pub fn allowsAction(self: Principal, action: Action) bool {
        return switch (action) {
            .read => if (self.kind_rules != null) self.allowsAnyDataAction(KA.read) else self.permissions.read,
            .write => if (self.kind_rules != null) self.allowsAnyDataAction(KA.write) else self.permissions.write,
            .admin => self.allowsCluster(CP.all_cluster),
        };
    }

    pub fn permitsKind(self: Principal, kind: []const u8) bool {
        if (self.kind_rules) |rules| {
            return wire.iam.effectiveKindActions(rules, kind) != 0;
        }
        const kinds = self.kinds orelse return true;
        for (kinds) |allowed| if (std.mem.eql(u8, allowed, kind)) return true;
        return false;
    }

    pub fn allows(self: Principal, action: Action, kind: ?[]const u8) bool {
        return switch (action) {
            .admin => self.allowsCluster(CP.all_cluster),
            .read => if (kind) |k|
                self.allowsData(KA.read, k)
            else if (self.kind_rules) |rules|
                wire.iam.isKindRulesSubset(&.{.{ .pattern = "*", .actions = KA.read }}, rules)
            else
                self.permissions.read and self.kinds == null,
            .write => if (kind) |k|
                self.allowsData(KA.write, k)
            else if (self.kind_rules) |rules|
                wire.iam.isKindRulesSubset(&.{.{ .pattern = "*", .actions = KA.write }}, rules)
            else
                self.permissions.write and self.kinds == null,
        };
    }

    /// Kind-scope predicate retained for concise kind checks.
    pub fn permits(self: Principal, kind: []const u8) bool {
        return self.permitsKind(kind);
    }

    /// Materialize effective `KindRule`s into `aa` for wire `PrincipalInfo` / API Key subset checks.
    pub fn materializeKindRules(self: Principal, aa: std.mem.Allocator) ![]wire.iam.KindRule {
        if (self.kind_rules) |rules| {
            const out = try aa.alloc(wire.iam.KindRule, rules.len);
            for (rules, out) |r, *dst| {
                dst.* = .{ .pattern = try aa.dupe(u8, r.pattern), .actions = r.actions };
            }
            return out;
        }
        var act: u8 = 0;
        if (self.permissions.read) act |= KA.read;
        if (self.permissions.write) act |= KA.write | KA.delete;
        if (self.permissions.read and self.permissions.write) act |= KA.by_query;
        if (act == 0) return &.{};
        if (self.kinds) |ks| {
            const out = try aa.alloc(wire.iam.KindRule, ks.len);
            for (ks, out) |k, *dst| {
                dst.* = .{ .pattern = try aa.dupe(u8, k), .actions = act };
            }
            return out;
        }
        const out = try aa.alloc(wire.iam.KindRule, 1);
        out[0] = .{ .pattern = try aa.dupe(u8, "*"), .actions = act };
        return out;
    }
};

pub const Credential = struct {
    /// Legacy shorthand: when `permissions == null`, grants `read + write` and
    /// sets `admin = management`. Rejects contradictory `management == true`
    /// paired with explicit `permissions.admin == false`.
    management: bool = false,
    /// Optional explicit least-privilege permissions (`read` / `write` / `admin`).
    permissions: ?Permissions = null,
    client: []const u8,
    token_sha256: [32]u8,
    kinds: ?[]const []const u8 = null,

    pub fn effectivePermissions(self: Credential) !Permissions {
        if (self.permissions) |p| {
            if (self.management and !p.admin) return error.InvalidCredentials;
            return p;
        }
        return .{ .read = true, .write = true, .admin = self.management };
    }
};

pub const AuthMatch = struct {
    principal: Principal,
    token_sha256: [32]u8,
};

fn credentialToPrincipal(cred: Credential) ?Principal {
    const perms = cred.effectivePermissions() catch return null;
    return .{
        .management = perms.admin,
        .permissions = perms,
        .client = cred.client,
        .kinds = cred.kinds,
    };
}

/// Constant-time digest scan across all credentials (does not short-circuit on
/// match so table position does not leak via timing). Fails closed (`null`) if
/// an unvalidated input credential has contradictory permission fields.
pub fn lookupByDigest(credentials: []const Credential, digest: [32]u8) ?Principal {
    var matched_idx: ?usize = null;
    for (credentials, 0..) |cred, i| {
        if (std.crypto.timing_safe.eql([32]u8, digest, cred.token_sha256)) {
            matched_idx = i;
        }
    }
    if (matched_idx) |idx| return credentialToPrincipal(credentials[idx]);
    return null;
}

pub fn authenticate(credentials: []const Credential, token: []const u8) !Principal {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(token, &digest, .{});
    return lookupByDigest(credentials, digest) orelse error.Unauthorized;
}

/// Immutable refcounted credential table snapshot. Swapped atomically during
/// zero-downtime `SIGHUP`/admin reloads while active sessions and in-flight
/// calls retain references to the snapshot backing their `Principal` slices.
pub const CredentialSnapshot = struct {
    allocator: std.mem.Allocator,
    refs: std.atomic.Value(usize) = .init(1),
    generation: u64 = 1,
    storage: std.heap.ArenaAllocator,
    credentials: []Credential,

    pub fn create(a: std.mem.Allocator, credentials: []const Credential, generation: u64) !*CredentialSnapshot {
        const self = try a.create(CredentialSnapshot);
        errdefer a.destroy(self);
        self.* = .{
            .allocator = a,
            .generation = generation,
            .storage = .init(a),
            .credentials = &.{},
        };
        errdefer self.storage.deinit();
        const owned = self.storage.allocator();
        self.credentials = try owned.dupe(Credential, credentials);
        for (self.credentials, 0..) |*client, i| {
            if (client.client.len == 0) return error.InvalidCredentials;
            const perms = try client.effectivePermissions();
            client.permissions = perms;
            client.management = perms.admin;
            for (self.credentials[0..i]) |prior| {
                if (std.mem.eql(u8, &prior.token_sha256, &client.token_sha256)) return error.DuplicateCredential;
            }
            client.client = try owned.dupe(u8, client.client);
            if (client.kinds) |kinds| {
                const copy = try owned.alloc([]const u8, kinds.len);
                for (copy, kinds) |*value, text| {
                    if (text.len == 0) return error.InvalidCredentials;
                    value.* = try owned.dupe(u8, text);
                }
                client.kinds = copy;
            }
        }
        return self;
    }

    pub fn retain(self: *CredentialSnapshot) *CredentialSnapshot {
        _ = self.refs.fetchAdd(1, .monotonic);
        return self;
    }

    pub fn release(self: *CredentialSnapshot) void {
        if (self.refs.fetchSub(1, .acq_rel) == 1) {
            const a = self.allocator;
            self.storage.deinit();
            a.destroy(self);
        }
    }

    pub fn lookup(self: *const CredentialSnapshot, digest: [32]u8) ?Principal {
        return lookupByDigest(self.credentials, digest);
    }

    pub fn authenticateToken(self: *const CredentialSnapshot, token: []const u8) !AuthMatch {
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(token, &digest, .{});
        const principal = lookupByDigest(self.credentials, digest) orelse return error.Unauthorized;
        return .{ .principal = principal, .token_sha256 = digest };
    }
};

fn rulesHaveAction(rules: []const wire.iam.KindRule, action_bit: u8) bool {
    for (rules) |r| {
        if ((r.actions & action_bit) == action_bit) return true;
    }
    return false;
}

pub const CompiledUser = struct {
    username: []const u8,
    principal_name: []const u8,
    password_hash: []const u8,
    principal_type: wire.iam.PrincipalType,
    roles: []const []const u8,
    cluster_perms: u32,
    kind_rules: []const wire.iam.KindRule,

    pub fn toPrincipal(self: CompiledUser) Principal {
        return .{
            .management = (self.cluster_perms & CP.all_cluster) == CP.all_cluster,
            .permissions = .{
                .read = rulesHaveAction(self.kind_rules, KA.read),
                .write = rulesHaveAction(self.kind_rules, KA.write),
                .admin = (self.cluster_perms & CP.all_cluster) == CP.all_cluster,
            },
            .client = self.principal_name,
            .kinds = null,
            .cluster_perms = self.cluster_perms,
            .kind_rules = self.kind_rules,
            .principal_type = self.principal_type,
            .roles = self.roles,
            .expires_at_ms = 0,
        };
    }
};

pub const CompiledApiKey = struct {
    id: []const u8,
    principal_name: []const u8,
    token_sha256: [32]u8,
    cluster_perms: u32,
    kind_rules: []const wire.iam.KindRule,
    expires_at_ms: u64,

    pub fn toPrincipal(self: CompiledApiKey) Principal {
        return .{
            .management = (self.cluster_perms & CP.all_cluster) == CP.all_cluster,
            .permissions = .{
                .read = rulesHaveAction(self.kind_rules, KA.read),
                .write = rulesHaveAction(self.kind_rules, KA.write),
                .admin = (self.cluster_perms & CP.all_cluster) == CP.all_cluster,
            },
            .client = self.principal_name,
            .kinds = null,
            .cluster_perms = self.cluster_perms,
            .kind_rules = self.kind_rules,
            .principal_type = .api_key,
            .roles = &.{},
            .expires_at_ms = self.expires_at_ms,
        };
    }
};

/// Immutable refcounted IAM projection compiled from `MetaState.iam` (`ZS-330`).
/// Swapped atomically on every `Meta-Raft` IAM commit so native sessions and
/// impersonation calls enforce instant user disablement and API key revocation
/// across all nodes with zero hot-path locking.
pub const IamSnapshot = struct {
    allocator: std.mem.Allocator,
    refs: std.atomic.Value(usize) = .init(1),
    version: u64 = 0,
    storage: std.heap.ArenaAllocator,
    users: std.StringHashMapUnmanaged(CompiledUser) = .empty,
    api_keys: []CompiledApiKey = &.{},

    pub fn createEmpty(a: std.mem.Allocator) !*IamSnapshot {
        const self = try a.create(IamSnapshot);
        self.* = .{
            .allocator = a,
            .version = 0,
            .storage = .init(a),
        };
        return self;
    }

    pub fn retain(self: *IamSnapshot) *IamSnapshot {
        _ = self.refs.fetchAdd(1, .monotonic);
        return self;
    }

    pub fn release(self: *IamSnapshot) void {
        if (self.refs.fetchSub(1, .acq_rel) == 1) {
            const a = self.allocator;
            self.storage.deinit();
            a.destroy(self);
        }
    }

    pub fn lookupApiKeyByDigest(self: *const IamSnapshot, digest: [32]u8, now_ms: u64) ?Principal {
        var matched_idx: ?usize = null;
        for (self.api_keys, 0..) |k, i| {
            if (std.crypto.timing_safe.eql([32]u8, digest, k.token_sha256)) {
                matched_idx = i;
            }
        }
        const idx = matched_idx orelse return null;
        const k = self.api_keys[idx];
        if (k.expires_at_ms != 0 and now_ms >= k.expires_at_ms) return null;
        return k.toPrincipal();
    }

    pub fn lookupActAs(self: *const IamSnapshot, act_as: []const u8, now_ms: u64) ?Principal {
        if (std.mem.startsWith(u8, act_as, "user:")) {
            const uname = act_as["user:".len..];
            const u = self.users.get(uname) orelse return null;
            return u.toPrincipal();
        }
        if (std.mem.startsWith(u8, act_as, "apikey:")) {
            const kid = act_as["apikey:".len..];
            for (self.api_keys) |k| {
                if (std.mem.eql(u8, k.id, kid)) {
                    if (k.expires_at_ms != 0 and now_ms >= k.expires_at_ms) return null;
                    return k.toPrincipal();
                }
            }
            return null;
        }
        return null;
    }
};

pub const AuthView = struct {
    cred: *CredentialSnapshot,
    iam: *IamSnapshot,

    pub fn retain(self: AuthView) AuthView {
        return .{ .cred = self.cred.retain(), .iam = self.iam.retain() };
    }

    pub fn release(self: AuthView) void {
        self.cred.release();
        self.iam.release();
    }

    pub fn lookup(self: AuthView, digest: [32]u8, now_ms: u64) ?Principal {
        if (self.cred.lookup(digest)) |p| return p;
        return self.iam.lookupApiKeyByDigest(digest, now_ms);
    }

    pub fn authenticateToken(self: AuthView, token: []const u8, now_ms: u64) !AuthMatch {
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(token, &digest, .{});
        const principal = self.lookup(digest, now_ms) orelse return error.Unauthorized;
        return .{ .principal = principal, .token_sha256 = digest };
    }
};

pub const Plan = struct { active: usize, input_bytes: usize, heap_bytes: usize, work_units: usize };

pub const Configuration = struct {
    environment: ?envs.Lease,
    cred_lock: std.Io.Mutex = .init,
    cred_snapshot: *CredentialSnapshot,
    iam_snapshot: *IamSnapshot,
    cred_generation: u64 = 1,
    plan: Plan,

    pub fn create(environment: *envs.Environment, credentials: []const Credential, plan: Plan, source_heap: usize) !*Configuration {
        if (plan.active == 0 or plan.work_units == 0 or plan.input_bytes < 64) return error.InvalidGatewayPlan;
        const per_call = try std.math.add(usize, plan.input_bytes, source_heap);
        if (plan.heap_bytes < per_call) return error.InsufficientGatewayBudget;
        var lease: ?envs.Lease = try environment.retain();
        errdefer envs.Lease.release(&lease);
        const a = lease.?.allocator();
        const initial_snap = try CredentialSnapshot.create(a, credentials, 1);
        errdefer initial_snap.release();
        const initial_iam = try IamSnapshot.createEmpty(a);
        errdefer initial_iam.release();
        const self = try a.create(Configuration);
        self.* = .{
            .environment = lease,
            .cred_snapshot = initial_snap,
            .iam_snapshot = initial_iam,
            .cred_generation = 1,
            .plan = plan,
        };
        return self;
    }

    pub fn retainCredentials(self: *Configuration) *CredentialSnapshot {
        const io = self.environment.?.io();
        self.cred_lock.lockUncancelable(io);
        const snap = self.cred_snapshot.retain();
        self.cred_lock.unlock(io);
        return snap;
    }

    pub fn retainAuthView(self: *Configuration) AuthView {
        const io = self.environment.?.io();
        self.cred_lock.lockUncancelable(io);
        const view = AuthView{
            .cred = self.cred_snapshot.retain(),
            .iam = self.iam_snapshot.retain(),
        };
        self.cred_lock.unlock(io);
        return view;
    }

    pub fn iamVersion(self: *Configuration) u64 {
        const io = self.environment.?.io();
        self.cred_lock.lockUncancelable(io);
        const v = self.iam_snapshot.version;
        self.cred_lock.unlock(io);
        return v;
    }

    pub fn commitIamSnapshot(self: *Configuration, next: *IamSnapshot) void {
        const io = self.environment.?.io();
        self.cred_lock.lockUncancelable(io);
        if (next.version <= self.iam_snapshot.version) {
            self.cred_lock.unlock(io);
            next.release();
            return;
        }
        const old = self.iam_snapshot;
        self.iam_snapshot = next;
        self.cred_lock.unlock(io);
        old.release();
    }

    pub fn credentialGeneration(self: *Configuration) u64 {
        const io = self.environment.?.io();
        self.cred_lock.lockUncancelable(io);
        const gen = self.cred_generation;
        self.cred_lock.unlock(io);
        return gen;
    }

    /// Build and validate a candidate `CredentialSnapshot` outside `cred_lock`
    /// so multi-component security reloads can commit atomically.
    pub fn prepareCredentials(self: *Configuration, next_creds: []const Credential) !*CredentialSnapshot {
        const a = self.environment.?.allocator();
        return CredentialSnapshot.create(a, next_creds, 0);
    }

    /// Infallibly install a prepared `CredentialSnapshot` (takes ownership of
    /// `next` and releases the replaced snapshot outside `cred_lock`).
    pub fn commitCredentials(self: *Configuration, next: *CredentialSnapshot) u64 {
        const io = self.environment.?.io();
        self.cred_lock.lockUncancelable(io);
        self.cred_generation += 1;
        const gen = self.cred_generation;
        next.generation = gen;
        const old = self.cred_snapshot;
        self.cred_snapshot = next;
        self.cred_lock.unlock(io);
        old.release();
        return gen;
    }

    pub fn replaceCredentials(self: *Configuration, next_creds: []const Credential) !u64 {
        const next = try self.prepareCredentials(next_creds);
        return self.commitCredentials(next);
    }

    pub fn destroy(self: *Configuration) void {
        self.cred_snapshot.release();
        self.iam_snapshot.release();
        const a = self.environment.?.allocator();
        var lease = self.environment;
        a.destroy(self);
        envs.Lease.release(&lease);
    }
};

test "RBAC Permissions enforce least-privilege defaults, conflict validation, and refcounted snapshot reload" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const sha = struct {
        fn of(s: []const u8) [32]u8 {
            var d: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(s, &d, .{});
            return d;
        }
    }.of;

    // Explicit `Permissions` defaults every omitted flag to `false`.
    const ro_json = try std.json.parseFromSlice(Permissions, a, "{\"read\":true}", .{});
    defer ro_json.deinit();
    try std.testing.expect(ro_json.value.read);
    try std.testing.expect(!ro_json.value.write);
    try std.testing.expect(!ro_json.value.admin);

    // Contradictory `management: true` + `permissions.admin: false` is rejected cleanly,
    // AND direct public `lookupByDigest` / `authenticate` fails closed instead of panicking.
    const bad = Credential{
        .client = "bad",
        .management = true,
        .permissions = Permissions.read_only,
        .token_sha256 = sha("bad-tok"),
    };
    try std.testing.expectError(error.InvalidCredentials, bad.effectivePermissions());
    const bad_slice = [_]Credential{bad};
    try std.testing.expect(lookupByDigest(&bad_slice, sha("bad-tok")) == null);
    try std.testing.expectError(error.Unauthorized, authenticate(&bad_slice, "bad-tok"));

    const env = try envs.Environment.create(a, io, null);
    defer env.destroy() catch unreachable;

    const initial_kinds = [_][]const u8{"article"};
    const initial = [_]Credential{
        .{ .client = "reader", .permissions = Permissions.read_only, .kinds = &initial_kinds, .token_sha256 = sha("tok-ro") },
        .{ .client = "writer", .permissions = Permissions.read_write, .token_sha256 = sha("tok-rw") },
        .{ .client = "legacy-admin", .management = true, .token_sha256 = sha("tok-adm") },
    };
    const cfg = try Configuration.create(env, &initial, .{ .active = 2, .input_bytes = 256, .heap_bytes = 4096, .work_units = 2 }, 512);
    defer cfg.destroy();

    // Retain generation 1 while swapping to generation 2 (revokes `tok-ro`, downgrades `tok-rw` to read-only).
    const snap1 = cfg.retainCredentials();
    defer snap1.release();
    const ro1 = try snap1.authenticateToken("tok-ro");
    try std.testing.expect(ro1.principal.allows(.read, "article"));
    try std.testing.expect(!ro1.principal.allows(.read, "secret"));
    try std.testing.expect(!ro1.principal.allows(.write, "article"));
    try std.testing.expect(!ro1.principal.allows(.admin, null));

    const updated = [_]Credential{
        .{ .client = "writer", .permissions = Permissions.read_only, .token_sha256 = sha("tok-rw") },
        .{ .client = "legacy-admin", .management = true, .token_sha256 = sha("tok-adm") },
    };
    const gen2 = try cfg.replaceCredentials(&updated);
    try std.testing.expectEqual(@as(u64, 2), gen2);

    const snap2 = cfg.retainCredentials();
    defer snap2.release();
    try std.testing.expect(snap2.lookup(ro1.token_sha256) == null);
    const downgraded = (try snap2.authenticateToken("tok-rw")).principal;
    try std.testing.expect(downgraded.allows(.read, "article"));
    try std.testing.expect(!downgraded.allows(.write, "article"));
    try std.testing.expect(!downgraded.allows(.admin, null));
    // Old retained `snap1` remains valid until `snap1.release()` with zero UAF.
    try std.testing.expectEqualStrings("reader", ro1.principal.client);

    // ZS-368: kind-scoped legacy credentials NEVER pass unscoped `allows(.admin/.read/.write, null)`
    // or `allowsAction(.admin)`, matching `allowsCluster(CP.all_cluster)` and `http_gateway/security.zig`.
    const scoped_admin = Principal{
        .management = true,
        .permissions = Permissions.admin_all,
        .client = "scoped-admin",
        .kinds = &initial_kinds,
    };
    try std.testing.expect(!scoped_admin.allowsAction(.admin));
    try std.testing.expect(!scoped_admin.allows(.admin, null));
    try std.testing.expect(!scoped_admin.allowsCluster(CP.all_cluster));
    try std.testing.expect(!scoped_admin.allows(.read, null));
    try std.testing.expect(!scoped_admin.allows(.write, null));
    try std.testing.expect(scoped_admin.allows(.read, "article"));
    try std.testing.expect(!scoped_admin.allows(.read, "secret"));

    const scoped_rules = [_]wire.iam.KindRule{.{ .pattern = "logs-*", .actions = KA.read }};
    const scoped_iam = Principal{
        .client = "user:scoped",
        .kinds = null,
        .cluster_perms = 0,
        .kind_rules = &scoped_rules,
    };
    try std.testing.expect(scoped_iam.allowsAction(.read));
    try std.testing.expect(!scoped_iam.allows(.read, null));
    try std.testing.expect(scoped_iam.allows(.read, "logs-app"));

    const wild_rules = [_]wire.iam.KindRule{.{ .pattern = "*", .actions = KA.read }};
    const wild_iam = Principal{
        .client = "user:wild",
        .kinds = null,
        .cluster_perms = 0,
        .kind_rules = &wild_rules,
    };
    try std.testing.expect(wild_iam.allows(.read, null));
}
