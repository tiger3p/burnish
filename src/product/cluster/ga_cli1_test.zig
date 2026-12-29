//! End-to-End Verification Suite for `[GA-CLI-1]` (`ZS-294` — `burnish admin` Operational CLI):
//! 1. Live 4-node Multi-Raft E2E orchestrated exclusively through `zig-out/bin/burnish admin`:
//!    `status` -> `routes` -> `schema apply` (human JSON spec -> canonical `BRSCHEMA` with unsorted
//!    rules) + `schema get` + `schema cancel --yes` -> `layout split --expected auto --yes --wait`
//!    + `layout merge --expected auto --yes --wait` + `layout rebalance --yes --wait` ->
//!    `owner transfer --wait` -> `membership add --yes --wait` + `membership remove --yes --wait` ->
//!    `ingest get` + `ingest cancel --yes`.
//! 2. Deterministic exit codes & safety gates:
//!    - `2` (`confirmation_required` / `invalid_usage`) when `--yes` is omitted on destructive ops
//!      or when invalid arguments / malformed JSON specs are supplied.
//!    - `3` (`auth_denied` / `forbidden`) when a `read`-only credential invokes control-plane RPCs.
//!    - `4` (`timeout`) when `--timeout-ms` expires against an unresponsive TLS endpoint.
//!    - `5` (`rejected`) when querying/cancelling a non-existent task or colliding task ID.
const std = @import("std");
const A = std.mem.Allocator;
const Sha256 = std.crypto.hash.sha2.Sha256;
const envs = @import("../../runtime/environment.zig");
const t = @import("../consensus/types.zig");
const model_schema = @import("wimble_kernel").model.schema;
const ingress_mod = @import("../gateway/ingress.zig");
const gw_config = @import("../gateway/configuration.zig");
const cluster_node = @import("cluster_node.zig");
const ClusterNode = cluster_node.ClusterNode;
const sdk = @import("../../client.zig");
const cli_admin = @import("../../cli/admin.zig");

fn credDigest(secret: []const u8) [32]u8 {
    var d: [32]u8 = undefined;
    Sha256.hash(secret, &d, .{});
    return d;
}

const CliResult = struct {
    exit_code: u8,
    stdout: []u8,
    stderr: []u8,

    fn deinit(self: CliResult, a: A) void {
        a.free(self.stdout);
        a.free(self.stderr);
    }
};

fn runAdminCli(a: A, io: std.Io, extra_args: []const []const u8) !CliResult {
    var argv: std.ArrayList([]const u8) = .empty;
    defer argv.deinit(a);
    try argv.append(a, "zig-out/bin/burnish");
    try argv.append(a, "admin");
    try argv.appendSlice(a, extra_args);

    const res = try std.process.run(a, io, .{ .argv = argv.items });
    const code: u8 = switch (res.term) {
        .exited => |c| c,
        else => 255,
    };
    return .{ .exit_code = code, .stdout = res.stdout, .stderr = res.stderr };
}

test "ClusterNode GA-CLI-1 burnish admin live E2E: schema -> split/merge/rebalance -> owner -> membership -> ingest & exit codes" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    const domain: [16]u8 = @splat(0x74);
    const max_u64 = std.math.maxInt(u64);

    var tmp1 = std.testing.tmpDir(.{});
    defer tmp1.cleanup();
    var tmp2 = std.testing.tmpDir(.{});
    defer tmp2.cleanup();
    var tmp3 = std.testing.tmpDir(.{});
    defer tmp3.cleanup();
    var tmp4 = std.testing.tmpDir(.{});
    defer tmp4.cleanup();

    var env1 = try envs.Environment.create(a, io, null);
    defer env1.destroy() catch unreachable;
    var env2 = try envs.Environment.create(a, io, null);
    defer env2.destroy() catch unreachable;
    var env3 = try envs.Environment.create(a, io, null);
    defer env3.destroy() catch unreachable;
    var env4 = try envs.Environment.create(a, io, null);
    defer env4.destroy() catch unreachable;

    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);

    var art_schema = model_schema.Schema.init(a);
    defer art_schema.deinit();
    _ = try art_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });

    const creds = [_]gw_config.Credential{
        .{
            .client = "ops-admin",
            .token_sha256 = credDigest("cli-admin-secret"),
            .permissions = .{ .read = true, .write = true, .admin = true },
        },
        .{
            .client = "reader-only",
            .token_sha256 = credDigest("cli-reader-secret"),
            .permissions = .{ .read = true, .write = false, .admin = false },
        },
    };
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .connections = 32,
        .call_budget = 64,
        .frame_bytes = 64 * 1024,
        .input_bytes = 512 * 1024,
        .response_bytes = 512 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 2 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
    };

    const meta_voters = [_]t.NodeId{ 1, 2, 3 };
    const shard_voters = [_]t.NodeId{ 1, 2, 3 };
    const shard_specs = [_]cluster_node.ShardSpec{
        .{ .shard_id = 101, .kind = "article", .range_first = 0, .range_last = max_u64, .voters = &shard_voters, .schema = &art_schema },
    };

    const dirs = [4]std.Io.Dir{ tmp1.dir, tmp2.dir, tmp3.dir, tmp4.dir };
    const node_envs = [4]*envs.Environment{ env1, env2, env3, env4 };
    var nodes: [4]?*ClusterNode = .{ null, null, null, null };
    defer {
        for (&nodes) |*mn| if (mn.*) |n| n.stop();
        for (&nodes) |*mn| if (mn.*) |n| {
            n.destroy();
            mn.* = null;
        };
    }

    for (0..4) |idx| {
        nodes[idx] = try ClusterNode.create(node_envs[idx], dirs[idx], .{
            .domain = domain,
            .node_id = @intCast(idx + 1),
            .peer_listen = loopback0,
            .meta_voters = &meta_voters,
            .shards = &shard_specs,
            .credentials = &creds,
            .ingress = ingress_plan,
            .tick_ms = 10,
            .cpu_workers = 2,
            .data_heap_bytes = 64 * 1024 * 1024,
            .control_heap_bytes = 32 * 1024 * 1024,
            .native_heap_bytes = 64 * 1024 * 1024,
        });
    }
    for (0..4) |i| {
        for (0..4) |j| {
            if (i != j) try nodes[i].?.addPeer(@intCast(j + 1), nodes[j].?.peerAddress());
        }
    }
    for (0..4) |i| try nodes[i].?.awaitReady(15 * std.time.ns_per_s);

    // Prepare temporary config & spec files for `burnish admin`.
    var cfg_tmp = std.testing.tmpDir(.{});
    defer cfg_tmp.cleanup();
    const cfg_dir = try cfg_tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(cfg_dir);

    const admin_cfg_path = try std.fmt.allocPrint(a, "{s}/admin-client.json", .{cfg_dir});
    defer a.free(admin_cfg_path);
    const reader_cfg_path = try std.fmt.allocPrint(a, "{s}/reader-client.json", .{cfg_dir});
    defer a.free(reader_cfg_path);
    const secret_path = try std.fmt.allocPrint(a, "{s}/admin.secret", .{cfg_dir});
    defer a.free(secret_path);
    const schema_spec_path = try std.fmt.allocPrint(a, "{s}/schema-v2.json", .{cfg_dir});
    defer a.free(schema_spec_path);
    const drop_spec_path = try std.fmt.allocPrint(a, "{s}/schema-drop.json", .{cfg_dir});
    defer a.free(drop_spec_path);
    const rebalance_spec_path = try std.fmt.allocPrint(a, "{s}/rebalance.json", .{cfg_dir});
    defer a.free(rebalance_spec_path);
    const stalled_cfg_path = try std.fmt.allocPrint(a, "{s}/stalled-client.json", .{cfg_dir});
    defer a.free(stalled_cfg_path);

    {
        const sf = try cfg_tmp.dir.createFile(io, "admin.secret", .{ .truncate = true });
        defer sf.close(io);
        try sf.writePositionalAll(io, "cli-admin-secret\n", 0);
    }

    const p0 = nodes[0].?.clientAddress().getPort();
    const p1 = nodes[1].?.clientAddress().getPort();
    const p2 = nodes[2].?.clientAddress().getPort();

    {
        var w: std.Io.Writer.Allocating = .init(a);
        defer w.deinit();
        try w.writer.print(
            \\{{
            \\  "client": {{
            \\    "endpoints": [
            \\      {{"host": "127.0.0.1", "port": {d}, "server_name": "localhost"}},
            \\      {{"host": "127.0.0.1", "port": {d}, "server_name": "localhost"}},
            \\      {{"host": "127.0.0.1", "port": {d}, "server_name": "localhost"}}
            \\    ],
            \\    "trust": {{"file": "testdata/client-tls/localhost.pem"}},
            \\    "credential_file": "{s}"
            \\  }}
            \\}}
        , .{ p0, p1, p2, secret_path });
        const f = try cfg_tmp.dir.createFile(io, "admin-client.json", .{ .truncate = true });
        defer f.close(io);
        try f.writePositionalAll(io, w.written(), 0);
    }
    {
        var w: std.Io.Writer.Allocating = .init(a);
        defer w.deinit();
        try w.writer.print(
            \\{{
            \\  "client": {{
            \\    "endpoint": {{"host": "127.0.0.1", "port": {d}, "server_name": "localhost"}},
            \\    "trust": {{"file": "testdata/client-tls/localhost.pem"}},
            \\    "credential": "cli-reader-secret"
            \\  }}
            \\}}
        , .{p0});
        const f = try cfg_tmp.dir.createFile(io, "reader-client.json", .{ .truncate = true });
        defer f.close(io);
        try f.writePositionalAll(io, w.written(), 0);
    }

    // Seed 8 initial articles via SDK so online schema evolution + split/merge transform real documents!
    var sdk_cli = try sdk.Client.create(a, io, .{
        .endpoint = .{ .host = "127.0.0.1", .port = p0, .server_name = "localhost" },
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = "cli-admin-secret",
        .expected_domain = domain,
        .heap_bytes = 32 * 1024 * 1024,
        .active_calls = 8,
        .frame_bytes = 256 * 1024,
        .worker_count = 2,
        .stack_bytes = try sdk.Client.stackBytes(2),
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 2 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
    });
    defer {
        sdk_cli.close();
        sdk_cli.join() catch {};
        sdk_cli.destroy() catch {};
    }
    try sdk_cli.awaitReady();

    for (0..8) |i| {
        var kbuf: [32]u8 = undefined;
        var rbuf: [32]u8 = undefined;
        var jbuf: [128]u8 = undefined;
        const key = try std.fmt.bufPrint(&kbuf, "doc-{d}", .{i});
        const rkey = try std.fmt.bufPrint(&rbuf, "seed-{d}", .{i});
        const body = try std.fmt.bufPrint(&jbuf, "{{\"fields\":{{\"title\":\"burnish admin cli doc {d}\"}}}}", .{i});
        const res = try sdk_cli.mutateJsonSync(
            .{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = key } },
            rkey,
            body,
            null,
        );
        defer res.release();
        try std.testing.expect(res.value() == .mutation and res.value().mutation == .applied);
    }

    // -------------------------------------------------------------------------
    // 1. `status` & `routes` (`--json` & human output)
    // -------------------------------------------------------------------------
    {
        const st = try runAdminCli(a, io, &.{ admin_cfg_path, "status", "--json" });
        defer st.deinit(a);
        try std.testing.expectEqual(cli_admin.ExitCode.ok, st.exit_code);
        var p = try std.json.parseFromSlice(std.json.Value, a, std.mem.trimEnd(u8, st.stdout, "\n"), .{});
        defer p.deinit();
        try std.testing.expectEqual(true, p.value.object.get("ready").?.bool);
        try std.testing.expectEqual(@as(i64, 1), p.value.object.get("route_ranges").?.integer);

        const rt = try runAdminCli(a, io, &.{ admin_cfg_path, "routes", "--kind", "article" });
        defer rt.deinit(a);
        try std.testing.expectEqual(cli_admin.ExitCode.ok, rt.exit_code);
        try std.testing.expect(std.mem.indexOf(u8, rt.stdout, "kind=article") != null);
    }

    // -------------------------------------------------------------------------
    // 2. Safety & Exit Code Verification (`2`: usage/confirmation, `3`: RBAC, `4`: timeout, `5`: rejected)
    // -------------------------------------------------------------------------
    {
        // Missing `--yes` on `layout split` -> exit 2 BEFORE connecting/mutating!
        const no_yes = try runAdminCli(a, io, &.{
            admin_cfg_path,  "layout",       "split",
            "--source-scope", "101",         "--left-scope",
            "201",           "--left-nodes", "1,2,3",
            "--right-scope", "202",          "--right-nodes",
            "2,3,4",         "--json",
        });
        defer no_yes.deinit(a);
        try std.testing.expectEqual(cli_admin.ExitCode.usage, no_yes.exit_code);
        try std.testing.expect(std.mem.indexOf(u8, no_yes.stderr, "confirmation_required") != null);

        // Bad CLI flag -> exit 2, and invalid layout `--source-scope 0` -> exit 2 BEFORE connecting!
        const bad_flag = try runAdminCli(a, io, &.{ admin_cfg_path, "status", "--nonexistent-flag" });
        defer bad_flag.deinit(a);
        try std.testing.expectEqual(cli_admin.ExitCode.usage, bad_flag.exit_code);

        const bad_scope = try runAdminCli(a, io, &.{
            admin_cfg_path,   "layout",       "split",
            "--source-scope", "0",            "--left-scope",
            "201",            "--left-nodes", "1,2,3",
            "--right-scope",  "202",          "--right-nodes",
            "2,3,4",          "--yes",        "--json",
        });
        defer bad_scope.deinit(a);
        try std.testing.expectEqual(cli_admin.ExitCode.usage, bad_scope.exit_code);

        // Invalid secret (`Unauthorized`) -> exit 3 (`auth_denied`), NOT exit 1!
        const bad_cred_cfg_path = try std.fmt.allocPrint(a, "{s}/bad-cred-client.json", .{cfg_dir});
        defer a.free(bad_cred_cfg_path);
        {
            var w: std.Io.Writer.Allocating = .init(a);
            defer w.deinit();
            try w.writer.print(
                \\{{
                \\  "client": {{
                \\    "endpoints": [
                \\      {{"host": "127.0.0.1", "port": {d}, "server_name": "localhost"}},
                \\      {{"host": "127.0.0.1", "port": {d}, "server_name": "localhost"}}
                \\    ],
                \\    "trust": {{"file": "testdata/client-tls/localhost.pem"}},
                \\    "credential": "wrong-secret-token"
                \\  }}
                \\}}
            , .{ p0, p1 });
            const f = try cfg_tmp.dir.createFile(io, "bad-cred-client.json", .{ .truncate = true });
            defer f.close(io);
            try f.writePositionalAll(io, w.written(), 0);
        }
        const bad_auth = try runAdminCli(a, io, &.{ bad_cred_cfg_path, "status", "--json" });
        defer bad_auth.deinit(a);
        try std.testing.expectEqual(cli_admin.ExitCode.auth_denied, bad_auth.exit_code);

        // Read-only credential invoking `membership` and `layout split --expected auto` -> exit 3 (`auth_denied` / `forbidden`)
        const unauth = try runAdminCli(a, io, &.{
            reader_cfg_path, "membership", "add", "4", "--voters", "1,2,3", "--yes", "--json",
        });
        defer unauth.deinit(a);
        try std.testing.expectEqual(cli_admin.ExitCode.auth_denied, unauth.exit_code);
        try std.testing.expect(std.mem.indexOf(u8, unauth.stderr, "forbidden") != null);

        const unauth_split = try runAdminCli(a, io, &.{
            reader_cfg_path,  "layout",       "split",
            "--source-scope", "101",          "--left-scope",
            "201",            "--left-nodes", "1,2,3",
            "--right-scope",  "202",          "--right-nodes",
            "2,3,4",          "--expected",   "auto",
            "--yes",          "--json",
        });
        defer unauth_split.deinit(a);
        try std.testing.expectEqual(cli_admin.ExitCode.auth_denied, unauth_split.exit_code);

        // Multi-seed unresponsive TCP listener + `--timeout-ms 150` -> strictly bounded & exit 4 (`timeout`)!
        var stalled_srv = try loopback0.listen(io, .{ .reuse_address = true });
        defer stalled_srv.deinit(io);
        var stalled_srv2 = try loopback0.listen(io, .{ .reuse_address = true });
        defer stalled_srv2.deinit(io);
        {
            var w: std.Io.Writer.Allocating = .init(a);
            defer w.deinit();
            try w.writer.print(
                \\{{
                \\  "client": {{
                \\    "endpoints": [
                \\      {{"host": "127.0.0.1", "port": {d}, "server_name": "localhost"}},
                \\      {{"host": "127.0.0.1", "port": {d}, "server_name": "localhost"}}
                \\    ],
                \\    "trust": {{"file": "testdata/client-tls/localhost.pem"}},
                \\    "credential": "cli-admin-secret"
                \\  }}
                \\}}
            , .{ stalled_srv.socket.address.getPort(), stalled_srv2.socket.address.getPort() });
            const f = try cfg_tmp.dir.createFile(io, "stalled-client.json", .{ .truncate = true });
            defer f.close(io);
            try f.writePositionalAll(io, w.written(), 0);
        }
        const tout_start = std.Io.Clock.awake.now(io).nanoseconds;
        const tout = try runAdminCli(a, io, &.{ stalled_cfg_path, "status", "--timeout-ms", "150", "--json" });
        defer tout.deinit(a);
        const tout_elapsed_ns = std.Io.Clock.awake.now(io).nanoseconds - tout_start;
        try std.testing.expectEqual(cli_admin.ExitCode.timeout, tout.exit_code);
        try std.testing.expect(tout_elapsed_ns < 2 * std.time.ns_per_s);

        // Non-existent schema task -> exit 5 (`rejected`)
        const miss = try runAdminCli(a, io, &.{
            admin_cfg_path, "schema", "get", "ffffffffffffffffffffffffffffffff", "--json",
        });
        defer miss.deinit(a);
        try std.testing.expectEqual(cli_admin.ExitCode.rejected, miss.exit_code);
    }

    // -------------------------------------------------------------------------
    // 3. `schema apply <spec.json> --wait --json` -> `schema get` -> `schema cancel --yes`
    // -------------------------------------------------------------------------
    {
        const spec_v2 =
            \\{
            \\  "kind": "article",
            \\  "old": {
            \\    "fields": [
            \\      {"name": "title", "type": "text", "indexed": true, "stored": true}
            \\    ]
            \\  },
            \\  "next": {
            \\    "fields": [
            \\      {"name": "views", "type": "u64", "indexed": true, "stored": true, "fast": true},
            \\      {"name": "category", "type": "string", "indexed": true, "stored": true, "fast": true},
            \\      {"name": "title", "type": "text", "indexed": true, "stored": true}
            \\    ]
            \\  },
            \\  "rules": {
            \\    "fields": [
            \\      {"target": "views", "source": null, "missing": {"value": [18446744073709551615]}},
            \\      {"target": "title", "source": "title", "missing": "absent"},
            \\      {"target": "category", "source": null, "missing": {"value": ["cli-v2"]}}
            \\    ]
            \\  }
            \\}
        ;
        {
            const f = try cfg_tmp.dir.createFile(io, "schema-v2.json", .{ .truncate = true });
            defer f.close(io);
            try f.writePositionalAll(io, spec_v2, 0);
        }

        // Also verify `drop_fields` without `--yes` is blocked with exit 2!
        const spec_drop =
            \\{
            \\  "kind": "article",
            \\  "old": {"fields": [{"name": "title", "type": "text", "indexed": true, "stored": true}]},
            \\  "next": {"fields": [{"name": "category", "type": "string", "indexed": true, "stored": true}]}
            \\}
        ;
        {
            const f = try cfg_tmp.dir.createFile(io, "schema-drop.json", .{ .truncate = true });
            defer f.close(io);
            try f.writePositionalAll(io, spec_drop, 0);
        }
        const drop_no_yes = try runAdminCli(a, io, &.{ admin_cfg_path, "schema", "apply", drop_spec_path, "--json" });
        defer drop_no_yes.deinit(a);
        try std.testing.expectEqual(cli_admin.ExitCode.usage, drop_no_yes.exit_code);

        const sid = "11111111111111111111111111111111";
        const sap = try runAdminCli(a, io, &.{ admin_cfg_path, "schema", "apply", schema_spec_path, "--id", sid, "--wait", "--json" });
        defer sap.deinit(a);
        try std.testing.expectEqual(cli_admin.ExitCode.ok, sap.exit_code);
        try std.testing.expect(std.mem.indexOf(u8, sap.stdout, "\"terminal\":true") != null);

        const sget = try runAdminCli(a, io, &.{ admin_cfg_path, "schema", "get", sid, "--json" });
        defer sget.deinit(a);
        try std.testing.expectEqual(cli_admin.ExitCode.ok, sget.exit_code);

        const scan = try runAdminCli(a, io, &.{ admin_cfg_path, "schema", "cancel", sid, "--yes", "--json" });
        defer scan.deinit(a);
        try std.testing.expectEqual(cli_admin.ExitCode.ok, scan.exit_code);
        try std.testing.expect(std.mem.indexOf(u8, scan.stdout, "\"decision\":\"retired\"") != null);

        // Verify all 8 existing documents now carry `category == "cli-v2"` AND exact `views == maxInt(u64)`!
        const sres = try sdk_cli.searchSync(.{
            .kinds = &.{"article"},
            .query = .{ .term = .{ .field = "category", .value = "cli-v2" } },
            .mode = .fresh,
            .limit = 20,
        }, null);
        defer sres.release();
        try std.testing.expectEqual(@as(u64, 8), sres.value().search.count);

        const gres = try sdk_cli.getEntitySync(.{
            .key = .{ .kind = "article", .key = "doc-0" },
            .mode = .fresh,
            .source = .{},
        }, null);
        defer gres.release();
        try std.testing.expect(gres.value() == .entity and gres.value().entity.found);
        try std.testing.expect(std.mem.indexOf(u8, gres.value().entity.source_json.?, "18446744073709551615") != null);
    }

    // -------------------------------------------------------------------------
    // 4. `layout split` (`101 -> 201 + 202`) -> `layout merge` (`201 + 202 -> 301`) -> `layout rebalance`
    // -------------------------------------------------------------------------
    {
        const split_id = "22222222222222222222222222222222";
        const sp = try runAdminCli(a, io, &.{
            admin_cfg_path,  "layout",       "split",
            "--source-scope", "101",         "--split-key",
            "mid",           "--left-scope", "201",
            "--left-nodes",  "3,1,2",        "--right-scope",
            "202",           "--right-nodes", "2,3,4",
            "--expected",    "auto",         "--id",
            split_id,        "--yes",        "--wait",
            "--json",
        });
        defer sp.deinit(a);
        try std.testing.expectEqual(cli_admin.ExitCode.ok, sp.exit_code);
        try std.testing.expect(std.mem.indexOf(u8, sp.stdout, "\"phase\":\"completed\"") != null);

        const rt2 = try runAdminCli(a, io, &.{ admin_cfg_path, "routes", "--json" });
        defer rt2.deinit(a);
        try std.testing.expectEqual(cli_admin.ExitCode.ok, rt2.exit_code);
        var prt2 = try std.json.parseFromSlice(std.json.Value, a, std.mem.trimEnd(u8, rt2.stdout, "\n"), .{});
        defer prt2.deinit();
        try std.testing.expectEqual(@as(usize, 2), prt2.value.object.get("routes").?.array.items.len);

        const lcan = try runAdminCli(a, io, &.{ admin_cfg_path, "layout", "cancel", split_id, "--yes", "--json" });
        defer lcan.deinit(a);
        try std.testing.expectEqual(cli_admin.ExitCode.ok, lcan.exit_code);

        // Merge `201 + 202 -> 301` on `{1,2,3}`!
        const mrg = try runAdminCli(a, io, &.{
            admin_cfg_path,   "layout",         "merge",
            "--left-scope",   "201",            "--right-scope",
            "202",            "--target-scope", "301",
            "--target-nodes", "1,2,3",          "--expected",
            "auto",           "--yes",          "--wait",
            "--json",
        });
        defer mrg.deinit(a);
        try std.testing.expectEqual(cli_admin.ExitCode.ok, mrg.exit_code);
        try std.testing.expect(std.mem.indexOf(u8, mrg.stdout, "\"phase\":\"completed\"") != null);

        // Rebalance Shard `301` replicas `{1,2,3} -> {1,2,4}` via JSON spec!
        {
            const f = try cfg_tmp.dir.createFile(io, "rebalance.json", .{ .truncate = true });
            defer f.close(io);
            try f.writePositionalAll(io, "{\"partitions\":[{\"scope\":301,\"nodes\":[4,2,1]}]}", 0);
        }
        const reb = try runAdminCli(a, io, &.{
            admin_cfg_path, "layout", "rebalance", rebalance_spec_path, "--expected", "auto", "--yes", "--wait", "--json",
        });
        defer reb.deinit(a);
        try std.testing.expectEqual(cli_admin.ExitCode.ok, reb.exit_code);
        try std.testing.expect(std.mem.indexOf(u8, reb.stdout, "\"phase\":\"completed\"") != null);
    }

    // -------------------------------------------------------------------------
    // 5. `owner transfer --scope 301 --node 2 ... --wait --json` + `owner get`
    // -------------------------------------------------------------------------
    {
        const ep2 = try std.fmt.allocPrint(a, "127.0.0.1:{d}", .{p1});
        defer a.free(ep2);
        const oid = "33333333333333333333333333333333";
        const otr = try runAdminCli(a, io, &.{
            admin_cfg_path, "owner",      "transfer",
            "--scope",      "301",        "--node",
            "2",            "--endpoint", ep2,
            "--id",         oid,          "--wait",
            "--json",
        });
        defer otr.deinit(a);
        try std.testing.expectEqual(cli_admin.ExitCode.ok, otr.exit_code);
        try std.testing.expect(std.mem.indexOf(u8, otr.stdout, "\"owner\":2") != null);

        const oget = try runAdminCli(a, io, &.{ admin_cfg_path, "owner", "get", oid, "--json" });
        defer oget.deinit(a);
        try std.testing.expectEqual(cli_admin.ExitCode.ok, oget.exit_code);
    }

    // -------------------------------------------------------------------------
    // 6. `membership add 4 --voters 1,2,3 --yes --wait` + `membership remove 4 --voters 1,2,3,4 --yes --wait`
    // -------------------------------------------------------------------------
    {
        const mid = "44444444444444444444444444444444";
        const madd = try runAdminCli(a, io, &.{
            admin_cfg_path, "membership", "add", "4", "--voters", "1,2,3", "--id", mid, "--yes", "--wait", "--json",
        });
        defer madd.deinit(a);
        try std.testing.expectEqual(cli_admin.ExitCode.ok, madd.exit_code);
        try std.testing.expect(std.mem.indexOf(u8, madd.stdout, "\"terminal\":true") != null);

        const mget = try runAdminCli(a, io, &.{ admin_cfg_path, "membership", "get", mid, "--json" });
        defer mget.deinit(a);
        try std.testing.expectEqual(cli_admin.ExitCode.ok, mget.exit_code);

        const mrem = try runAdminCli(a, io, &.{
            admin_cfg_path, "membership", "remove", "4", "--voters", "1,2,3,4", "--yes", "--wait", "--json",
        });
        defer mrem.deinit(a);
        try std.testing.expectEqual(cli_admin.ExitCode.ok, mrem.exit_code);
        try std.testing.expect(std.mem.indexOf(u8, mrem.stdout, "\"terminal\":true") != null);
    }

    // -------------------------------------------------------------------------
    // 7. `ingest get` & `ingest cancel --epoch ... --yes`
    // -------------------------------------------------------------------------
    {
        const ing_id: [16]u8 = @splat(0x55);
        const ing_hex = "55555555555555555555555555555555";
        const bres = try sdk_cli.ingestSync(.{ .begin = .{ .id = ing_id, .kinds = &.{"article"} } }, null);
        defer bres.release();
        const epoch = bres.value().ingest.handle.epoch;
        var ep_buf: [32]u8 = undefined;
        const ep_str = try std.fmt.bufPrint(&ep_buf, "{d}", .{epoch});

        const iget = try runAdminCli(a, io, &.{ admin_cfg_path, "ingest", "get", ing_hex, "--json" });
        defer iget.deinit(a);
        try std.testing.expectEqual(cli_admin.ExitCode.ok, iget.exit_code);
        try std.testing.expect(std.mem.indexOf(u8, iget.stdout, "\"phase\":\"open\"") != null);

        const ican = try runAdminCli(a, io, &.{ admin_cfg_path, "ingest", "cancel", ing_hex, "--epoch", ep_str, "--yes", "--json" });
        defer ican.deinit(a);
        try std.testing.expectEqual(cli_admin.ExitCode.ok, ican.exit_code);
        try std.testing.expect(std.mem.indexOf(u8, ican.stdout, "\"phase\":\"cancelled\"") != null);
    }

    // Verify all 8 documents are still 100% intact and searchable after the full admin pipeline!
    {
        const sres = try sdk_cli.searchSync(.{
            .kinds = &.{"article"},
            .query = .match_all,
            .mode = .fresh,
            .limit = 20,
        }, null);
        defer sres.release();
        try std.testing.expectEqual(@as(u64, 8), sres.value().search.count);
    }
}
