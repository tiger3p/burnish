//! End-to-End Verification Suite for `[GA-QUERY-1]` (`ZS-292`):
//! 1. Point-GET (`Method.get_entity`) lifecycle across local & remote shards:
//!    missing -> PUT (all field types + references) -> filtered `_source` ->
//!    disabled `_source` -> PATCH (`incarnation` stable, `revision` changed) ->
//!    DELETE (`found=false`) -> recreate (`incarnation` changed) -> `.fresh` /
//!    `.at_least` consistency -> RBAC enforcement (`forbidden`).
//! 2. Multi-shard distributed `_source` filtering, `highlight` (`<mark>`,
//!    `offsets=true`, `sentence` + `bm25`, explicit non-offset field rejection
//!    even on 0-hit queries), global DF/IDF `explain` (identical global IDF and
//!    `docFreq=3` / `docCount=6` across shards with unequal local DFs 1 vs 2),
//!    and `candidate_window` + frozen-window / regular `next_page` hydration.
//! 3. Live `burnish-http` Gateway E2E: `GET /v1/entities/{kind}/{key}`
//!    (`200 OK`, `404 Not Found`, `HEAD`, query params) and `POST /v1/search`
//!    (`_source`, `highlight`, nested `explanation`).
const std = @import("std");
const A = std.mem.Allocator;
const envs = @import("../../runtime/environment.zig");
const t = @import("../consensus/types.zig");
const model_schema = @import("wimble_kernel").model.schema;
const source_schema = @import("../source/schema.zig");
const ids = @import("../source/identity.zig");
const wire = @import("../../protocol/client/root.zig");
const ingress_mod = @import("../gateway/ingress.zig");
const gw_config = @import("../gateway/configuration.zig");
const cluster_node = @import("cluster_node.zig");
const ClusterNode = cluster_node.ClusterNode;
const ShardSpec = cluster_node.ShardSpec;
const sdk = @import("../../client.zig");

fn sha256Of(token: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(token, &out, .{});
    return out;
}

fn makeSdkClient(a: A, io: std.Io, addr: std.Io.net.IpAddress, domain: [16]u8, token: []const u8) !*sdk.Client {
    const c = try sdk.Client.create(a, io, .{
        .endpoint = .{ .host = "127.0.0.1", .port = addr.getPort(), .server_name = "localhost" },
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = token,
        .expected_domain = domain,
        .heap_bytes = 16 << 20,
        .active_calls = 8,
        .connections = 2,
        .frame_bytes = 64 * 1024,
        .worker_count = 1,
        .stack_bytes = try sdk.Client.stackBytes(1),
        .handshake_ns = 3 * std.time.ns_per_s,
        .drain_ns = 2 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
        .default_input_limit = 256 * 1024,
        .default_response_bytes = 256 * 1024,
        .default_deadline_ns = 5 * std.time.ns_per_s,
    });
    errdefer {
        c.close();
        c.join() catch {};
        c.destroy() catch {};
    }
    try c.awaitReady();
    return c;
}

fn httpRaw(a: A, io: std.Io, addr: std.Io.net.IpAddress, req: []const u8) ![]u8 {
    var stream = try addr.connect(io, .{ .mode = .stream });
    defer stream.close(io);
    const fd = stream.socket.handle;
    var sent: usize = 0;
    while (sent < req.len) {
        const n = std.c.write(fd, req[sent..].ptr, req.len - sent);
        if (n <= 0) return error.WriteFailed;
        sent += @intCast(n);
    }
    const is_head_req = std.mem.startsWith(u8, req, "HEAD ");
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    var buf: [4096]u8 = undefined;
    while (true) {
        if (std.mem.indexOf(u8, out.items, "\r\n\r\n")) |sep| {
            if (is_head_req) break;
            const head = out.items[0..sep];
            const body = out.items[sep + 4 ..];
            var cl_opt: ?usize = null;
            var hit = std.mem.splitSequence(u8, head, "\r\n");
            _ = hit.next();
            while (hit.next()) |line| {
                if (std.ascii.startsWithIgnoreCase(line, "content-length:")) {
                    const cl_s = std.mem.trim(u8, line["content-length:".len..], " \t");
                    cl_opt = std.fmt.parseInt(usize, cl_s, 10) catch null;
                    break;
                }
            }
            if (cl_opt) |cl| {
                if (body.len >= cl) break;
            }
        }
        const n = std.c.read(fd, &buf, buf.len);
        if (n == 0) break;
        if (n < 0) {
            if (std.posix.errno(n) == .INTR) continue;
            return error.ReadFailed;
        }
        try out.appendSlice(a, buf[0..@intCast(n)]);
    }
    return out.toOwnedSlice(a);
}

fn httpBody(raw: []const u8) ![]const u8 {
    const sep = std.mem.indexOf(u8, raw, "\r\n\r\n") orelse return error.InvalidHttpResponse;
    return raw[sep + 4 ..];
}

fn keyHashHighBit(kind: []const u8, key: []const u8) !bool {
    const dig = try ids.entityDigest(.{ .kind = kind, .key = key });
    const h = std.mem.readInt(u64, dig[0..8], .big);
    return h >= 0x8000_0000_0000_0000;
}

fn findKeysForHalf(a: A, kind: []const u8, high_half: bool, count: usize) ![][]u8 {
    const out = try a.alloc([]u8, count);
    var found: usize = 0;
    errdefer {
        for (out[0..found]) |k| a.free(k);
        a.free(out);
    }
    var n: usize = 0;
    while (found < count) : (n += 1) {
        const cand = try std.fmt.allocPrint(a, "doc-{d}", .{n});
        if (try keyHashHighBit(kind, cand) == high_half) {
            out[found] = cand;
            found += 1;
        } else {
            a.free(cand);
        }
    }
    return out;
}

fn findExplainFactorValue(tree: wire.types.ExplainTree, needle: []const u8) ?f32 {
    for (tree.nodes) |node| {
        if (std.mem.indexOf(u8, node.description, needle) != null) return node.value;
    }
    return null;
}

test "GA-QUERY-1 E2E: 3-node multi-shard Point-GET lifecycle, distributed _source/highlight/global-IDF explain, candidate_window+paging, and HTTP Gateway" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const domain: [16]u8 = @splat(0x92);

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    // Schema with opt-in `offsets = true, stored = true` highlightable field + non-offset field + multi-valued/json/binary/u64/bool + reference.
    var art_schema = model_schema.Schema.init(a);
    defer art_schema.deinit();
    _ = try art_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true, .offsets = true });
    _ = try art_schema.addField(.{ .name = "body", .type = .text, .indexed = true, .stored = true, .offsets = true });
    _ = try art_schema.addField(.{ .name = "raw_no_offset", .type = .text, .indexed = true, .stored = true, .offsets = false });
    _ = try art_schema.addField(.{ .name = "tags", .type = .string, .multi_valued = true });
    _ = try art_schema.addField(.{ .name = "views", .type = .u64 });
    _ = try art_schema.addField(.{ .name = "active", .type = .boolean });
    _ = try art_schema.addField(.{ .name = "meta", .type = .json });
    _ = try art_schema.addField(.{ .name = "blob", .type = .binary, .indexed = false });

    const art_refs = [_]source_schema.Reference{.{ .name = "by_author", .target_kind = "author" }};

    var auth_schema = model_schema.Schema.init(a);
    defer auth_schema.deinit();
    _ = try auth_schema.addField(.{ .name = "name", .type = .text, .indexed = true, .stored = true });

    const creds = [_]gw_config.Credential{
        .{
            .client = "full-user",
            .token_sha256 = sha256Of("full-secret"),
            .permissions = .{ .read = true, .write = true, .admin = true },
        },
        .{
            .client = "author-only",
            .token_sha256 = sha256Of("author-secret"),
            .permissions = .{ .read = true },
            .kinds = &.{"author"},
        },
        .{
            .client = "writer-no-read",
            .token_sha256 = sha256Of("write-secret"),
            .permissions = .{ .write = true },
        },
    };

    // Node 1 hosts Shard 101 (low half); Node 3 hosts Shard 102 (high half); Node 2 hosts both.
    // Every request sent to Node 1 exercises BOTH local Shard 101 AND remote Shard 102 over PeerRpc!
    const v12 = [_]t.NodeId{ 1, 2 };
    const v23 = [_]t.NodeId{ 2, 3 };
    const v123 = [_]t.NodeId{ 1, 2, 3 };
    const shards = [_]ShardSpec{
        .{
            .shard_id = 101,
            .kind = "article",
            .range_first = 0,
            .range_last = 0x7fff_ffff_ffff_ffff,
            .voters = &v12,
            .schema = &art_schema,
            .references = &art_refs,
        },
        .{
            .shard_id = 102,
            .kind = "article",
            .range_first = 0x8000_0000_0000_0000,
            .range_last = std.math.maxInt(u64),
            .voters = &v23,
            .schema = &art_schema,
            .references = &art_refs,
        },
        .{
            .shard_id = 201,
            .kind = "author",
            .range_first = 0,
            .range_last = std.math.maxInt(u64),
            .voters = &v123,
            .schema = &auth_schema,
        },
    };

    var dirs: [3]std.testing.TmpDir = .{ std.testing.tmpDir(.{}), std.testing.tmpDir(.{}), std.testing.tmpDir(.{}) };
    defer for (&dirs) |*d| d.cleanup();
    var nodes: [3]?*ClusterNode = .{ null, null, null };
    defer for (nodes) |m| if (m) |n| n.destroy();

    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .connections = 12,
        .call_budget = 24,
        .frame_bytes = 64 * 1024,
        .input_bytes = 1024 * 1024,
        .response_bytes = 1024 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 2 * std.time.ns_per_s,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .certificate_bytes = 16 * 1024,
    };

    for (0..3) |i| {
        nodes[i] = try ClusterNode.create(root_env, dirs[i].dir, .{
            .node_id = @intCast(i + 1),
            .domain = domain,
            .peer_listen = loopback0,
            .ingress = ingress_plan,
            .credentials = &creds,
            .meta_voters = &v123,
            .shards = &shards,
            .tick_ms = 10,
        });
    }
    for (0..3) |i| {
        for (0..3) |j| {
            if (i == j) continue;
            try nodes[i].?.addPeer(@intCast(j + 1), nodes[j].?.peerAddress());
        }
    }
    for (nodes) |n| try n.?.awaitReady(8 * std.time.ns_per_s);

    const client = try makeSdkClient(a, io, nodes[0].?.clientAddress(), domain, "full-secret");
    defer {
        client.close();
        client.join() catch {};
        client.destroy() catch {};
    }

    // Pick deterministic keys landing on Shard 101 (local to Node 1) AND Shard 102 (remote from Node 1).
    const low_keys = try findKeysForHalf(a, "article", false, 3);
    defer {
        for (low_keys) |k| a.free(k);
        a.free(low_keys);
    }
    const high_keys = try findKeysForHalf(a, "article", true, 4);
    defer {
        for (high_keys) |k| a.free(k);
        a.free(high_keys);
    }

    // -------------------------------------------------------------------------
    // Part 1: Point-GET Lifecycle (Remote Shard 102 from Node 1!)
    // -------------------------------------------------------------------------
    const life_key = high_keys[3]; // guaranteed on remote Shard 102 (NOT mounted on Node 1)

    // 1a. Missing key returns found=false, present=false, source_json=null.
    {
        const res = try client.getEntitySync(.{
            .key = .{ .kind = "article", .key = life_key },
            .mode = .fresh,
        }, null);
        defer res.release();
        try std.testing.expect(res.value() == .entity);
        const ent = res.value().entity;
        try std.testing.expect(!ent.found);
        try std.testing.expect(!ent.entity.present);
        try std.testing.expect(ent.source_json == null);
    }

    // 1b. PUT full rich document + references -> Point-GET with `.at_least(wv)`.
    var put_inc1: [32]u8 = undefined;
    var put_rev1: [32]u8 = undefined;
    var put_ver1: wire.types.WriteVersion = undefined;
    {
        const body =
            \\{"fields":{"title":"Initial Zig","body":"Point get canonical body.","raw_no_offset":"plain","tags":["zig","raft"],"views":77,"active":true,"meta":{"tier":2},"blob":"aGkh"},"references":{"by_author":[{"kind":"author","key":"ada"}]}}
        ;
        const r = try client.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = life_key } }, "life-put-1", body, null);
        defer r.release();
        try std.testing.expect(r.value() == .mutation and r.value().mutation == .applied);
        const ap = r.value().mutation.applied;
        put_inc1 = ap.entity.incarnation;
        put_rev1 = ap.entity.revision;
        put_ver1 = ap.version;
    }
    {
        const res = try client.getEntitySync(.{
            .key = .{ .kind = "article", .key = life_key },
            .mode = .{ .at_least = put_ver1 },
        }, null);
        defer res.release();
        const ent = res.value().entity;
        try std.testing.expect(ent.found);
        try std.testing.expect(ent.entity.present);
        try std.testing.expectEqualSlices(u8, &put_inc1, &ent.entity.incarnation);
        try std.testing.expectEqualSlices(u8, &put_rev1, &ent.entity.revision);
        var parsed = try std.json.parseFromSlice(std.json.Value, a, ent.source_json.?, .{});
        defer parsed.deinit();
        const fobj = parsed.value.object.get("fields").?.object;
        try std.testing.expectEqualStrings("Initial Zig", fobj.get("title").?.string);
        try std.testing.expectEqual(@as(i64, 77), fobj.get("views").?.integer);
        try std.testing.expectEqual(true, fobj.get("active").?.bool);
        try std.testing.expectEqual(@as(f64, 2.0), switch (fobj.get("meta").?.object.get("tier").?) {
            .integer => |iv| @as(f64, @floatFromInt(iv)),
            .float => |fv| fv,
            else => unreachable,
        });
        try std.testing.expectEqualStrings("aGkh", fobj.get("blob").?.string);
        try std.testing.expectEqual(@as(usize, 2), fobj.get("tags").?.array.items.len);
        const robj = parsed.value.object.get("references").?.object;
        try std.testing.expectEqualStrings("ada", robj.get("by_author").?.array.items[0].object.get("key").?.string);
    }

    // 1c. Filtered Point-GET (`includes` / `excludes` / `include_references = false`) & disabled `_source`.
    {
        const res = try client.getEntitySync(.{
            .key = .{ .kind = "article", .key = life_key },
            .mode = .fresh,
            .source = .{ .includes = &.{ "title", "views", "tags" }, .excludes = &.{"tags"}, .include_references = false },
        }, null);
        defer res.release();
        const ent = res.value().entity;
        try std.testing.expect(ent.found);
        var parsed = try std.json.parseFromSlice(std.json.Value, a, ent.source_json.?, .{});
        defer parsed.deinit();
        const fobj = parsed.value.object.get("fields").?.object;
        try std.testing.expectEqual(@as(usize, 2), fobj.count());
        try std.testing.expect(fobj.get("title") != null and fobj.get("views") != null);
        try std.testing.expect(fobj.get("tags") == null);
        try std.testing.expect(parsed.value.object.get("references") == null);
    }
    {
        const res = try client.getEntitySync(.{
            .key = .{ .kind = "article", .key = life_key },
            .mode = .fresh,
            .source = .{ .enabled = false },
        }, null);
        defer res.release();
        const ent = res.value().entity;
        try std.testing.expect(ent.found);
        try std.testing.expect(ent.source_json == null);
        try std.testing.expectEqualSlices(u8, &put_inc1, &ent.entity.incarnation);
    }

    // 1d. PATCH -> same `incarnation`, new `revision`, patched field updated & untouched fields preserved.
    var patch_rev: [32]u8 = undefined;
    var patch_ver: wire.types.WriteVersion = undefined;
    {
        const r = try client.mutateJsonSync(.{ .domain = domain, .operation = .patch, .key = .{ .kind = "article", .key = life_key } }, "life-patch-1", "{\"fields\":{\"views\":999}}", null);
        defer r.release();
        const ap = r.value().mutation.applied;
        patch_rev = ap.entity.revision;
        patch_ver = ap.version;
        try std.testing.expectEqualSlices(u8, &put_inc1, &ap.entity.incarnation);
        try std.testing.expect(!std.mem.eql(u8, &put_rev1, &patch_rev));
    }
    {
        const res = try client.getEntitySync(.{
            .key = .{ .kind = "article", .key = life_key },
            .mode = .{ .at_least = patch_ver },
        }, null);
        defer res.release();
        const ent = res.value().entity;
        try std.testing.expect(ent.found);
        try std.testing.expectEqualSlices(u8, &put_inc1, &ent.entity.incarnation);
        try std.testing.expectEqualSlices(u8, &patch_rev, &ent.entity.revision);
        var parsed = try std.json.parseFromSlice(std.json.Value, a, ent.source_json.?, .{});
        defer parsed.deinit();
        const fobj = parsed.value.object.get("fields").?.object;
        try std.testing.expectEqual(@as(i64, 999), fobj.get("views").?.integer);
        try std.testing.expectEqualStrings("Initial Zig", fobj.get("title").?.string);
    }

    // 1e. DELETE -> Point-GET returns `found=false`.
    var del_ver: wire.types.WriteVersion = undefined;
    {
        const r = try client.mutateJsonSync(.{ .domain = domain, .operation = .delete, .key = .{ .kind = "article", .key = life_key } }, "life-del-1", null, null);
        defer r.release();
        del_ver = r.value().mutation.applied.version;
    }
    {
        const res = try client.getEntitySync(.{
            .key = .{ .kind = "article", .key = life_key },
            .mode = .{ .at_least = del_ver },
        }, null);
        defer res.release();
        const ent = res.value().entity;
        try std.testing.expect(!ent.found);
        try std.testing.expect(!ent.entity.present);
        try std.testing.expect(ent.source_json == null);
    }

    // 1f. Recreate -> brand-new `incarnation` (`!= put_inc1`), then DELETE so corpus has exactly 6 docs for Part 2.
    {
        const r = try client.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = life_key } }, "life-put-2", "{\"fields\":{\"title\":\"Reborn\"}}", null);
        defer r.release();
        const ap = r.value().mutation.applied;
        try std.testing.expect(!std.mem.eql(u8, &put_inc1, &ap.entity.incarnation));

        const gres = try client.getEntitySync(.{
            .key = .{ .kind = "article", .key = life_key },
            .mode = .{ .at_least = ap.version },
        }, null);
        defer gres.release();
        const ent = gres.value().entity;
        try std.testing.expect(ent.found);
        try std.testing.expectEqualSlices(u8, &ap.entity.incarnation, &ent.entity.incarnation);
        try std.testing.expect(std.mem.indexOf(u8, ent.source_json.?, "\"title\":\"Reborn\"") != null);

        const d2 = try client.mutateJsonSync(.{ .domain = domain, .operation = .delete, .key = .{ .kind = "article", .key = life_key } }, "life-del-2", null, null);
        defer d2.release();
    }

    // 1g. RBAC enforcement on Point-GET (`author-only` and `writer-no-read` forbidden on `"article"`).
    {
        const c_auth = try makeSdkClient(a, io, nodes[0].?.clientAddress(), domain, "author-secret");
        defer {
            c_auth.close();
            c_auth.join() catch {};
            c_auth.destroy() catch {};
        }
        const r1 = try c_auth.getEntitySync(.{ .key = .{ .kind = "article", .key = life_key }, .mode = .nrt }, null);
        defer r1.release();
        try std.testing.expect(r1.value() == .failure and r1.value().failure.code == .forbidden);

        const c_wr = try makeSdkClient(a, io, nodes[0].?.clientAddress(), domain, "write-secret");
        defer {
            c_wr.close();
            c_wr.join() catch {};
            c_wr.destroy() catch {};
        }
        const r2 = try c_wr.getEntitySync(.{ .key = .{ .kind = "article", .key = life_key }, .mode = .nrt }, null);
        defer r2.release();
        try std.testing.expect(r2.value() == .failure and r2.value().failure.code == .forbidden);
    }

    // -------------------------------------------------------------------------
    // Part 2: Multi-Shard Distributed `_source`, `highlight`, Global DF/IDF `explain`,
    //         and `candidate_window` + Frozen-Window / Regular `next_page` Hydration
    // -------------------------------------------------------------------------
    // Seed 6 documents across Shard 101 (local, 3 docs, local DF("burnish") = 1)
    // and Shard 102 (remote, 3 docs, local DF("burnish") = 2) -> Global DF = 3, Global N = 6!
    // Give `low_keys[0]` and `high_keys[0]` IDENTICAL `body` text so their global BM25
    // scores MUST be equal (proving global IDF instead of local DF=1 vs DF=2)!
    const shared_body = "First intro sentence. Fast burnish distributed engine powers global bm25. Final note.";
    const docs = [_]struct { key: []const u8, req_id: []const u8, body: []const u8 }{
        // Shard 101 (local): 1 matching + 2 filler
        .{ .key = low_keys[0], .req_id = "s1", .body = "{\"fields\":{\"title\":\"Shard Low Match\",\"body\":\"" ++ shared_body ++ "\",\"raw_no_offset\":\"no offset\",\"views\":100}}" },
        .{ .key = low_keys[1], .req_id = "s2", .body = "{\"fields\":{\"title\":\"Shard Low Filler A\",\"body\":\"Unrelated filler text alpha.\",\"raw_no_offset\":\"no offset\",\"views\":10}}" },
        .{ .key = low_keys[2], .req_id = "s3", .body = "{\"fields\":{\"title\":\"Shard Low Filler B\",\"body\":\"Unrelated filler text beta.\",\"raw_no_offset\":\"no offset\",\"views\":20}}" },
        // Shard 102 (remote): 2 matching + 1 filler
        .{ .key = high_keys[0], .req_id = "s4", .body = "{\"fields\":{\"title\":\"Shard High Match A\",\"body\":\"" ++ shared_body ++ "\",\"raw_no_offset\":\"no offset\",\"views\":200}}" },
        .{ .key = high_keys[1], .req_id = "s5", .body = "{\"fields\":{\"title\":\"Shard High Match B\",\"body\":\"Another burnish burnish double match sentence.\",\"raw_no_offset\":\"no offset\",\"views\":300}}" },
        .{ .key = high_keys[2], .req_id = "s6", .body = "{\"fields\":{\"title\":\"Shard High Filler\",\"body\":\"Unrelated filler text gamma.\",\"raw_no_offset\":\"no offset\",\"views\":30}}" },
    };
    var max_ver: wire.types.WriteVersion = .{ .domain = domain, .sequence = 0 };
    for (docs) |d| {
        const r = try client.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = d.key } }, d.req_id, d.body, null);
        defer r.release();
        try std.testing.expect(r.value() == .mutation and r.value().mutation == .applied);
        const v = r.value().mutation.applied.version;
        if (v.sequence > max_ver.sequence) max_ver = v;
    }

    // 2a. Distributed search with filtered `_source`, `highlight` (`sentence` + `bm25`), and global DF/IDF `explain`.
    {
        var sb = sdk.SearchBuilder.init(a);
        defer sb.deinit();
        try sb.setKinds(&.{"article"});
        try sb.setTerm("body", "burnish");
        sb.setMode(.{ .at_least = max_ver });
        sb.setLimit(10);
        try sb.setSource(.{ .includes = &.{ "title", "views" }, .include_references = false });
        try sb.setHighlight(.{
            .fields = &.{"body"},
            .max_passages = 2,
            .passage_chars = 160,
            .passage_mode = .sentence,
            .passage_scorer = .bm25,
        });
        sb.setExplain(true);

        const res = try client.searchSync(try sb.build(), null);
        defer res.release();
        try std.testing.expect(res.value() == .search);
        const sr = res.value().search;
        try std.testing.expectEqual(@as(u64, 3), sr.count);
        try std.testing.expectEqual(@as(usize, 3), sr.hits.len);

        var low_score: ?f32 = null;
        var high_score: ?f32 = null;
        for (sr.hits) |hit| {
            // Filtered `_source` present and excludes `body` / `raw_no_offset`
            try std.testing.expect(hit.source_json != null);
            var parsed = try std.json.parseFromSlice(std.json.Value, a, hit.source_json.?, .{});
            defer parsed.deinit();
            const fobj = parsed.value.object.get("fields").?.object;
            try std.testing.expectEqual(@as(usize, 2), fobj.count());
            try std.testing.expect(fobj.get("title") != null and fobj.get("views") != null);
            try std.testing.expect(fobj.get("body") == null);

            // Highlight contains `<mark>burnish</mark>` on field `body`
            try std.testing.expectEqual(@as(usize, 1), hit.highlights.len);
            try std.testing.expectEqualStrings("body", hit.highlights[0].field);
            try std.testing.expect(hit.highlights[0].passages.len >= 1);
            try std.testing.expect(std.mem.indexOf(u8, hit.highlights[0].passages[0].html, "<mark>burnish</mark>") != null);

            // Global DF/IDF explain (`root.value == hit.score` and explicit global df=3, N=6 — NOT local df=1 or df=2!)
            try std.testing.expect(hit.explanation != null);
            const exp = hit.explanation.?;
            try std.testing.expectApproxEqAbs(hit.score, exp.nodes[exp.root].value, 1e-5);
            const exp_docs = findExplainFactorValue(exp, "field document count (explicit corpus statistics)") orelse return error.MissingExplainCorpusDocs;
            const exp_df = findExplainFactorValue(exp, "document frequency (blended when applicable)") orelse return error.MissingExplainDf;
            try std.testing.expectApproxEqAbs(@as(f32, 6.0), exp_docs, 1e-5);
            try std.testing.expectApproxEqAbs(@as(f32, 3.0), exp_df, 1e-5);

            if (std.mem.eql(u8, hit.key, low_keys[0])) low_score = hit.score;
            if (std.mem.eql(u8, hit.key, high_keys[0])) high_score = hit.score;
        }
        // Identical text on Shard 101 (local df=1) and Shard 102 (local df=2) MUST receive identical global BM25 scores!
        try std.testing.expect(low_score != null and high_score != null);
        try std.testing.expectApproxEqAbs(low_score.?, high_score.?, 1e-5);
    }

    // 2b. Explicit highlight on non-offset field fails deterministically even on 0-hit query!
    {
        var sb = sdk.SearchBuilder.init(a);
        defer sb.deinit();
        try sb.setKinds(&.{"article"});
        try sb.setTerm("body", "nevermatchesanything");
        sb.setMode(.fresh);
        try sb.setHighlight(.{ .fields = &.{"raw_no_offset"} });
        const res = try client.searchSync(try sb.build(), null);
        defer res.release();
        try std.testing.expect(res.value() == .failure);
        try std.testing.expectEqual(wire.types.Code.invalid_input, res.value().failure.code);
    }

    // 2c. `candidate_window` (`query = .match_all`, lexical branch) + frozen-window `next_page` hydration!
    {
        var qb = sdk.QueryBuilder.init(a);
        defer qb.deinit();
        const t_id = try qb.term("body", "burnish");
        const br_plan = try qb.build(t_id);

        var wb = sdk.WindowBuilder.init(a);
        defer wb.deinit();
        try wb.addLexicalBranch(br_plan, 10, 1.0);
        wb.setSize(10);

        var sb = sdk.SearchBuilder.init(a);
        defer sb.deinit();
        try sb.setKinds(&.{"article"});
        sb.setMatchAll();
        try sb.setWindow(try wb.build());
        sb.setMode(.{ .at_least = max_ver });
        sb.setLimit(1);
        sb.setPage(30 * std.time.ns_per_s);
        sb.setSourceAll();
        try sb.setHighlight(.{ .fields = &.{"body"} });
        sb.setExplain(true);

        const p1 = try client.searchSync(try sb.build(), null);
        defer p1.release();
        try std.testing.expect(p1.value() == .search);
        const sr1 = p1.value().search;
        try std.testing.expectEqual(@as(usize, 1), sr1.hits.len);
        try std.testing.expect(sr1.hits[0].source_json != null);
        try std.testing.expect(sr1.hits[0].highlights.len == 1);
        try std.testing.expect(std.mem.indexOf(u8, sr1.hits[0].highlights[0].passages[0].html, "<mark>burnish</mark>") != null);
        try std.testing.expect(sr1.hits[0].explanation != null);
        try std.testing.expectApproxEqAbs(sr1.hits[0].score, sr1.hits[0].explanation.?.nodes[0].value, 1e-5);
        try std.testing.expect(sr1.page != null);

        // Fetch Page 2 over the frozen window cursor -> MUST hydrate Page 2 with `_source`, `<mark>`, and `explain`!
        const p2 = try client.nextPageSync(.{ .cursor = sr1.page.?.cursor, .sequence = 2, .size = 2 }, null);
        defer p2.release();
        try std.testing.expect(p2.value() == .search);
        const sr2 = p2.value().search;
        try std.testing.expectEqual(@as(usize, 2), sr2.hits.len);
        for (sr2.hits) |hit| {
            try std.testing.expect(hit.source_json != null);
            try std.testing.expect(hit.highlights.len == 1);
            try std.testing.expect(std.mem.indexOf(u8, hit.highlights[0].passages[0].html, "<mark>burnish</mark>") != null);
            try std.testing.expect(hit.explanation != null);
            try std.testing.expectApproxEqAbs(hit.score, hit.explanation.?.nodes[0].value, 1e-5);
        }

        const cp = try client.closePageSync(sr1.page.?.cursor, null);
        defer cp.release();
    }

    // 2d. Non-window paged search `next_page` hydration (exercises `hydrate_skip`).
    {
        var sb = sdk.SearchBuilder.init(a);
        defer sb.deinit();
        try sb.setKinds(&.{"article"});
        try sb.setTerm("body", "burnish");
        sb.setMode(.{ .at_least = max_ver });
        sb.setLimit(1);
        sb.setPage(30 * std.time.ns_per_s);
        sb.setSourceAll();
        try sb.setHighlight(.{ .fields = &.{"body"} });

        const p1 = try client.searchSync(try sb.build(), null);
        defer p1.release();
        const cur = p1.value().search.page.?.cursor;
        const p2 = try client.nextPageSync(.{ .cursor = cur, .sequence = 2, .size = 2 }, null);
        defer p2.release();
        const sr2 = p2.value().search;
        try std.testing.expectEqual(@as(usize, 2), sr2.hits.len);
        for (sr2.hits) |hit| {
            try std.testing.expect(hit.source_json != null);
            try std.testing.expectEqual(@as(usize, 1), hit.highlights.len);
        }
        const cp = try client.closePageSync(cur, null);
        defer cp.release();
    }

    // 2e. `candidate_window` with non-`match_all` `outer` filter + 2 differing-similarity
    //     lexical branches (`k1=2.0, b=0.0` on `body` + `k1=1.2, b=0.75` on `title`),
    //     proving `outer` never overwrites custom branch similarity and highlights merge cleanly.
    {
        var qb_outer = sdk.QueryBuilder.init(a);
        defer qb_outer.deinit();
        const out_id = try qb_outer.exists("views");
        const outer_plan = try qb_outer.build(out_id);

        var qb1 = sdk.QueryBuilder.init(a);
        defer qb1.deinit();
        const t1 = try qb1.term("body", "burnish");
        var br1 = try qb1.build(t1);
        br1.similarity = .{ .k1 = 2.0, .b = 0.0 };

        var qb2 = sdk.QueryBuilder.init(a);
        defer qb2.deinit();
        const t2 = try qb2.term("title", "match");
        var br2 = try qb2.build(t2);
        br2.similarity = .{ .k1 = 1.2, .b = 0.75 };

        var wb = sdk.WindowBuilder.init(a);
        defer wb.deinit();
        try wb.addLexicalBranch(br1, 10, 1.0);
        try wb.addLexicalBranch(br2, 10, 1.0);
        wb.setSize(10);

        var sb = sdk.SearchBuilder.init(a);
        defer sb.deinit();
        try sb.setKinds(&.{"article"});
        try sb.setQuery(.{ .plan = outer_plan });
        try sb.setWindow(try wb.build());
        sb.setMode(.{ .at_least = max_ver });
        sb.setLimit(5);
        try sb.setHighlight(.{ .fields = &.{ "body", "title" } });
        sb.setExplain(true);

        const res = try client.searchSync(try sb.build(), null);
        defer res.release();
        try std.testing.expect(res.value() == .search);
        const sr = res.value().search;
        try std.testing.expectEqual(@as(usize, 3), sr.hits.len);
        const h0 = sr.hits[0];
        try std.testing.expectEqual(@as(usize, 2), h0.highlights.len);
        const exp = h0.explanation.?;
        try std.testing.expectEqual(@as(usize, 2), exp.nodes[exp.root].children.len);
        // Verify custom `k1 = 2.0` factor is preserved (NOT overwritten by `outer`'s default `k1 = 1.2`!).
        var saw_k1_2 = false;
        for (exp.nodes) |n| {
            if (std.mem.indexOf(u8, n.description, "k1") != null and @abs(n.value - 2.0) < 1e-5) {
                saw_k1_2 = true;
                break;
            }
        }
        try std.testing.expect(saw_k1_2);
    }

    // 2f. Misrouted remote `op == 8` (`remotePointGet` sending a Shard-101 key to Shard 102)
    //     MUST reject with `error.ShardNotLocal` instead of returning false-negative `found=false`.
    {
        const cluster_query_rpc = @import("cluster_query_rpc.zig");
        try std.testing.expectError(
            error.ShardNotLocal,
            cluster_query_rpc.remotePointGet(
                nodes[0].?,
                a,
                102,
                max_ver.sequence,
                .{ .kind = "article", .key = low_keys[0] },
                .{},
                5 * std.time.ns_per_s,
                null,
            ),
        );
    }

    // -------------------------------------------------------------------------
    // Part 3: Live `burnish-http` Gateway E2E (`GET`/`HEAD` Point-GET + `POST /v1/search`)
    // -------------------------------------------------------------------------
    const ep_str = try std.fmt.allocPrint(a, "127.0.0.1:{d}", .{nodes[0].?.clientAddress().getPort()});
    defer a.free(ep_str);

    var child = try std.process.spawn(io, .{
        .argv = &.{
            "zig-out/bin/burnish-http",
            "--listen", "127.0.0.1:0",
            "--endpoint", ep_str,
            "--server-name", "localhost",
            "--trust", "testdata/client-tls/localhost.pem",
            "--credential", "full-secret",
            "--workers", "2",
            "--connections", "2",
            "--active-calls", "8",
        },
        .stdout = .pipe,
        .stderr = .ignore,
    });
    var child_waited = false;
    defer if (!child_waited) {
        std.posix.kill(child.id.?, .TERM) catch {};
        _ = child.wait(io) catch {};
    };

    var line_buf: [256]u8 = undefined;
    var line_len: usize = 0;
    while (line_len < line_buf.len) {
        const n = try child.stdout.?.readStreaming(io, &.{line_buf[line_len .. line_len + 1]});
        if (n == 0) return error.GatewayExitedEarly;
        if (line_buf[line_len] == '\n') break;
        line_len += 1;
    }
    const ready_line = line_buf[0..line_len];
    const prefix = "ready http=127.0.0.1:";
    try std.testing.expect(std.mem.startsWith(u8, ready_line, prefix));
    const gaddr = try std.Io.net.IpAddress.parse("127.0.0.1", try std.fmt.parseInt(u16, ready_line[prefix.len..], 10));

    // 3a. HTTP `GET /v1/entities/article/<high_key>?mode=fresh&source_includes=title,views` -> 200 OK
    {
        const req = try std.fmt.allocPrint(
            a,
            "GET /v1/entities/article/{s}?mode=fresh&source_includes=title,views HTTP/1.1\r\nHost: localhost\r\n\r\n",
            .{high_keys[0]},
        );
        defer a.free(req);
        const resp = try httpRaw(a, io, gaddr, req);
        defer a.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 200 OK\r\n"));
        var parsed = try std.json.parseFromSlice(std.json.Value, a, try httpBody(resp), .{});
        defer parsed.deinit();
        try std.testing.expectEqual(true, parsed.value.object.get("found").?.bool);
        try std.testing.expectEqualStrings(high_keys[0], parsed.value.object.get("key").?.string);
        const fobj = parsed.value.object.get("_source").?.object.get("fields").?.object;
        try std.testing.expectEqual(@as(usize, 2), fobj.count());
        try std.testing.expectEqualStrings("Shard High Match A", fobj.get("title").?.string);
        try std.testing.expectEqual(@as(i64, 200), fobj.get("views").?.integer);
    }

    // 3b. HTTP `HEAD /v1/entities/article/<high_key>?mode=fresh` -> 200 OK, empty body
    {
        const req = try std.fmt.allocPrint(
            a,
            "HEAD /v1/entities/article/{s}?mode=fresh HTTP/1.1\r\nHost: localhost\r\n\r\n",
            .{high_keys[0]},
        );
        defer a.free(req);
        const resp = try httpRaw(a, io, gaddr, req);
        defer a.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expectEqual(@as(usize, 0), (try httpBody(resp)).len);
    }

    // 3c. HTTP `GET /v1/entities/article/missing-doc?mode=fresh` -> 404 Not Found with `found:false`
    {
        const resp = try httpRaw(a, io, gaddr, "GET /v1/entities/article/missing-doc?mode=fresh HTTP/1.1\r\nHost: localhost\r\n\r\n");
        defer a.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 404 Not Found\r\n"));
        var parsed = try std.json.parseFromSlice(std.json.Value, a, try httpBody(resp), .{});
        defer parsed.deinit();
        try std.testing.expectEqual(false, parsed.value.object.get("found").?.bool);
    }

    // 3d. HTTP `POST /v1/search` with `source`, `highlight`, and `explain`
    {
        const sbody =
            \\{"kinds":["article"],"query":{"term":{"field":"body","value":"burnish"}},"mode":"fresh","limit":5,"source":["title"],"highlight":{"fields":["body"]},"explain":true}
        ;
        const req = try std.fmt.allocPrint(
            a,
            "POST /v1/search HTTP/1.1\r\nHost: localhost\r\nContent-Length: {d}\r\n\r\n{s}",
            .{ sbody.len, sbody },
        );
        defer a.free(req);
        const resp = try httpRaw(a, io, gaddr, req);
        defer a.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 200 OK\r\n"));
        var parsed = try std.json.parseFromSlice(std.json.Value, a, try httpBody(resp), .{});
        defer parsed.deinit();
        const hits = parsed.value.object.get("hits").?.array.items;
        try std.testing.expectEqual(@as(usize, 3), hits.len);
        const h0 = hits[0].object;
        try std.testing.expect(h0.get("_source").?.object.get("fields").?.object.get("title") != null);
        const hl0 = h0.get("highlight").?.object.get("body").?.array.items[0].object.get("html").?.string;
        try std.testing.expect(std.mem.indexOf(u8, hl0, "<mark>burnish</mark>") != null);
        const exp0 = h0.get("explanation").?.object;
        try std.testing.expectEqual(true, exp0.get("matched").?.bool);
        try std.testing.expect(exp0.get("details").?.array.items.len >= 1);
    }

    // 3e. HTTP Point-GET `mode=at_least`, `%2C` field name preservation, empty `source_includes=` 400,
    //     non-empty `GET` body 400, and `"_source": []` / `{"includes":[]}` 400.
    {
        var dom_hex: [32]u8 = undefined;
        const hex_chars = "0123456789abcdef";
        for (domain, 0..) |b, di| {
            dom_hex[di * 2] = hex_chars[b >> 4];
            dom_hex[di * 2 + 1] = hex_chars[b & 0x0f];
        }
        const req_al = try std.fmt.allocPrint(
            a,
            "GET /v1/entities/article/{s}?mode=at_least&version={d}&domain={s}&source_includes=a%2Cb,title HTTP/1.1\r\nHost: localhost\r\n\r\n",
            .{ high_keys[0], max_ver.sequence, dom_hex },
        );
        defer a.free(req_al);
        const resp_al = try httpRaw(a, io, gaddr, req_al);
        defer a.free(resp_al);
        try std.testing.expect(std.mem.startsWith(u8, resp_al, "HTTP/1.1 200 OK\r\n"));

        const resp_empty_inc = try httpRaw(a, io, gaddr, "GET /v1/entities/article/missing-doc?source_includes= HTTP/1.1\r\nHost: localhost\r\n\r\n");
        defer a.free(resp_empty_inc);
        try std.testing.expect(std.mem.startsWith(u8, resp_empty_inc, "HTTP/1.1 400 Bad Request\r\n"));

        const resp_get_body = try httpRaw(a, io, gaddr, "GET /v1/entities/article/missing-doc HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}");
        defer a.free(resp_get_body);
        try std.testing.expect(std.mem.startsWith(u8, resp_get_body, "HTTP/1.1 400 Bad Request\r\n"));

        const bad_arr = "{\"kinds\":[\"article\"],\"query\":\"match_all\",\"source\":[]}";
        const req_bad_arr = try std.fmt.allocPrint(
            a,
            "POST /v1/search HTTP/1.1\r\nHost: localhost\r\nContent-Length: {d}\r\n\r\n{s}",
            .{ bad_arr.len, bad_arr },
        );
        defer a.free(req_bad_arr);
        const resp_bad_arr = try httpRaw(a, io, gaddr, req_bad_arr);
        defer a.free(resp_bad_arr);
        try std.testing.expect(std.mem.startsWith(u8, resp_bad_arr, "HTTP/1.1 400 Bad Request\r\n"));

        const bad_obj_inc = "{\"kinds\":[\"article\"],\"query\":\"match_all\",\"source\":{\"includes\":[]}}";
        const req_bad_obj = try std.fmt.allocPrint(
            a,
            "POST /v1/search HTTP/1.1\r\nHost: localhost\r\nContent-Length: {d}\r\n\r\n{s}",
            .{ bad_obj_inc.len, bad_obj_inc },
        );
        defer a.free(req_bad_obj);
        const resp_bad_obj = try httpRaw(a, io, gaddr, req_bad_obj);
        defer a.free(resp_bad_obj);
        try std.testing.expect(std.mem.startsWith(u8, resp_bad_obj, "HTTP/1.1 400 Bad Request\r\n"));
    }

    try std.posix.kill(child.id.?, .TERM);
    const term = try child.wait(io);
    child_waited = true;
    try std.testing.expect(term == .exited and term.exited == 0);

    // -------------------------------------------------------------------------
    // Part 3b: Multi-Kind (`kinds = null`) Highlight, SDK Stateless Failover
    //          Classification, and Canonical N-1 Wire Framing
    // -------------------------------------------------------------------------
    {
        try std.testing.expect(@import("../../sdk/call.zig").isStatelessReadMethod(.get_entity));

        // Canonical N-1 wire framing: appending an all-empty `\x00\x00\x00` inspect trailer
        // MUST fail `readSearch` with `error.TrailingInput`.
        var enc_buf: [256]u8 = undefined;
        var w_enc = wire.bytes.Writer{ .bytes = &enc_buf };
        try wire.methods.writeSearch(&w_enc, .{
            .kinds = &.{"article"},
            .query = .match_all,
            .mode = .nrt,
            .limit = 5,
        });
        const base_len = w_enc.offset;
        @memset(enc_buf[base_len .. base_len + 3], 0);
        var wire_arena = std.heap.ArenaAllocator.init(a);
        defer wire_arena.deinit();
        try std.testing.expectError(
            error.TrailingInput,
            wire.methods.readSearch(wire_arena.allocator(), enc_buf[0 .. base_len + 3], domain),
        );

        // Unscoped (`kinds = null`) search spanning `"article"` + `"author"` with explicit
        // `highlight.fields = &.{"body"}` MUST succeed (`"article"` has `body`, `"author"` skips it).
        const r_auth_put = try client.mutateJsonSync(
            .{ .domain = domain, .operation = .put, .key = .{ .kind = "author", .key = "ada" } },
            "mk-auth-put-1",
            "{\"fields\":{\"name\":\"Ada Lovelace\"}}",
            null,
        );
        defer r_auth_put.release();
        const auth_ver = r_auth_put.value().mutation.applied.version;

        var qb_mk = sdk.QueryBuilder.init(a);
        defer qb_mk.deinit();
        const mk_b = try qb_mk.term("body", "burnish");
        const mk_n = try qb_mk.term("name", "ada");
        const mk_root = try qb_mk.boolean(.{ .should = &.{ mk_b, mk_n }, .minimum_should_match = 1 });
        const mk_plan = try qb_mk.build(mk_root);

        var sb_mk = sdk.SearchBuilder.init(a);
        defer sb_mk.deinit();
        try sb_mk.setQuery(.{ .plan = mk_plan });
        sb_mk.setMode(.{ .at_least = auth_ver });
        sb_mk.setLimit(10);
        sb_mk.setSourceAll();
        try sb_mk.setHighlight(.{ .fields = &.{"body"} });
        const mk_res = try client.searchSync(try sb_mk.build(), null);
        defer mk_res.release();
        try std.testing.expect(mk_res.value() == .search);
        var saw_article_hl = false;
        var saw_author_empty_hl = false;
        for (mk_res.value().search.hits) |hit| {
            try std.testing.expect(hit.source_json != null);
            if (std.mem.eql(u8, hit.kind, "article")) {
                try std.testing.expectEqual(@as(usize, 1), hit.highlights.len);
                saw_article_hl = true;
            } else if (std.mem.eql(u8, hit.kind, "author")) {
                try std.testing.expectEqual(@as(usize, 0), hit.highlights.len);
                saw_author_empty_hl = true;
            }
        }
        try std.testing.expect(saw_article_hl and saw_author_empty_hl);

        // Explicit typo field across `kinds = null` MUST still fail with `invalid_input`!
        var sb_typo = sdk.SearchBuilder.init(a);
        defer sb_typo.deinit();
        try sb_typo.setQuery(.match_all);
        sb_typo.setMode(.{ .at_least = max_ver });
        sb_typo.setLimit(5);
        try sb_typo.setHighlight(.{ .fields = &.{"nonexistent_field"} });
        const typo_res = try client.searchSync(try sb_typo.build(), null);
        defer typo_res.release();
        try std.testing.expect(typo_res.value() == .failure);
        try std.testing.expectEqual(wire.types.Code.invalid_input, typo_res.value().failure.code);
    }

    // -------------------------------------------------------------------------
    // Part 4: Deterministic `BRIMAGE5` Warm Restart Single-SSOT Highlight Proof
    // -------------------------------------------------------------------------
    // Drive cross-shard reverse drain + explicit `checkpointAllLocalShards()` on Node 3
    // BEFORE stopping it, verify `manifest.brimg` is durably written on Shard 102,
    // restart Node 3, verify `adopted_restart_image == true` (O(1) `BRIMAGE5` open with
    // zero `BodyStore` rebuild), and verify Single-SSOT auto-highlighting & `_source`!
    {
        var ckpt_ok = false;
        for (0..60) |_| {
            try nodes[0].?.checkpointAllLocalShards();
            try nodes[1].?.checkpointAllLocalShards();
            try nodes[2].?.checkpointAllLocalShards();
            nodes[2].?.raft_lock.lockUncancelable(io);
            const w102 = nodes[2].?.local_shards.get(102).?;
            nodes[2].?.raft_lock.unlock(io);
            w102.lock.lockUncancelable(io);
            const has_ckpt = w102.last_clean_checkpoint != null and
                w102.last_clean_checkpoint.?.applied_index == w102.engine.state.applied_index and
                w102.engine.state.live_count > 0;
            w102.lock.unlock(io);
            if (has_ckpt) {
                ckpt_ok = true;
                break;
            }
            try io.sleep(.fromMilliseconds(25), .awake);
        }
        try std.testing.expect(ckpt_ok);
        _ = try dirs[2].dir.statFile(io, "shards/shard-102/shard.ckpt", .{});
        const rhead = try dirs[2].dir.statFile(io, "shards/shard-102/restart-102", .{});
        try std.testing.expectEqual(@as(u64, 32), rhead.size);

        nodes[2].?.destroy();
        nodes[2] = null;

        nodes[2] = try ClusterNode.create(root_env, dirs[2].dir, .{
            .node_id = 3,
            .domain = domain,
            .peer_listen = loopback0,
            .ingress = ingress_plan,
            .credentials = &creds,
            .meta_voters = &v123,
            .shards = &shards,
            .tick_ms = 10,
        });
        try nodes[2].?.addPeer(1, nodes[0].?.peerAddress());
        try nodes[2].?.addPeer(2, nodes[1].?.peerAddress());
        try nodes[0].?.addPeer(3, nodes[2].?.peerAddress());
        try nodes[1].?.addPeer(3, nodes[2].?.peerAddress());
        try nodes[2].?.awaitReady(8 * std.time.ns_per_s);

        nodes[2].?.raft_lock.lockUncancelable(io);
        const w102_restarted = nodes[2].?.local_shards.get(102).?;
        nodes[2].?.raft_lock.unlock(io);
        try std.testing.expect(w102_restarted.adopted_restart_image);

        const c_restarted = try makeSdkClient(a, io, nodes[2].?.clientAddress(), domain, "full-secret");
        defer {
            c_restarted.close();
            c_restarted.join() catch {};
            c_restarted.destroy() catch {};
        }

        var sb = sdk.SearchBuilder.init(a);
        defer sb.deinit();
        try sb.setKinds(&.{"article"});
        try sb.setTerm("body", "burnish");
        sb.setMode(.{ .at_least = max_ver });
        sb.setLimit(10);
        sb.setSourceAll();
        try sb.setHighlight(.{}); // Auto-highlight exercises `isUserStored` after restart!
        const res = try c_restarted.searchSync(try sb.build(), null);
        defer res.release();
        try std.testing.expect(res.value() == .search);
        try std.testing.expectEqual(@as(usize, 3), res.value().search.hits.len);
        try std.testing.expect(res.value().search.count_exact);
        for (res.value().search.hits) |hit| {
            try std.testing.expect(hit.source_json != null);
            try std.testing.expect(hit.highlights.len >= 1);
        }

        // ZS-321 live remote-shard `op = 2` RPC + inspect + exact_count=false E2E parity.
        sb.setExactCount(false);
        sb.setLimit(2);
        const res_approx = try c_restarted.searchSync(try sb.build(), null);
        defer res_approx.release();
        try std.testing.expect(res_approx.value() == .search);
        try std.testing.expect(!res_approx.value().search.count_exact);
        try std.testing.expectEqual(@as(usize, 2), res_approx.value().search.hits.len);
        try std.testing.expect(res_approx.value().search.count >= 2 and res_approx.value().search.count <= 3);
        for (res_approx.value().search.hits, 0..) |hit, hi| {
            try std.testing.expectEqualStrings(res.value().search.hits[hi].key, hit.key);
            try std.testing.expect(hit.source_json != null);
            try std.testing.expect(hit.highlights.len >= 1);
        }
    }
}
