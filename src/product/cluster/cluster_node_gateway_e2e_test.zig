//! ClusterNode live E2E tests: SDK, Prometheus /metrics, burnish-http gateway, C11/Python client, and keyset parity.
const std = @import("std");
const A = std.mem.Allocator;
const envs = @import("../../runtime/environment.zig");
const t = @import("../consensus/types.zig");
const raft_host = @import("../host/raft_host.zig");
const meta_state = @import("meta_state.zig");
const shard_state = @import("../shard/shard_state.zig");
const shard_codec = @import("shard_codec.zig");
const shard_split = @import("shard_split.zig");
const cluster_control = @import("cluster_control.zig");
const cluster_rebalance = @import("cluster_rebalance.zig");
const reverse_coordinator = @import("reverse_coordinator.zig");
const schema_def = @import("schema_def.zig");
const model_schema = @import("wimble_kernel").model.schema;
const source_schema = @import("../source/schema.zig");
const ids = @import("../source/identity.zig");
const wire = @import("../../protocol/client/root.zig");
const ingress_mod = @import("../gateway/ingress.zig");
const gw_config = @import("../gateway/configuration.zig");
const cluster_node = @import("cluster_node.zig");
const ClusterNode = cluster_node.ClusterNode;
const ShardSpec = cluster_node.ShardSpec;
const meta_ckpt_file = cluster_node.meta_ckpt_file;
const loadMetaCheckpointIfPresentWithCipher = cluster_node.loadMetaCheckpointIfPresentWithCipher;

const test_support = @import("cluster_test_support.zig");
const testTokenHash = test_support.testTokenHash;
const httpProbe = test_support.httpProbe;
const httpRequest = test_support.httpRequest;

const DropPeerConfig = struct {
    domain: [16]u8,
    nonce: [16]u8,
    features: u64,
    client_name: []const u8,
    enable_ingest: bool = false,
    bulk_id: [16]u8 = @splat(0),
    bulk_chain: [32]u8 = @splat(0),
    fail_on_mutate_marker: ?[]const u8 = null,
};

const DropPeerServer = struct {
    const channels = @import("../../net/channel.zig");
    const Slot = struct {
        id: u64,
        method: wire.types.Method,
        st: wire.stream.Stream,
        server_fail: bool = false,
    };
    cfg: DropPeerConfig,
    channel: *channels.Channel = undefined,
    input: [4096]u8 = undefined,
    pending: [8192]u8 = undefined,
    pending_len: usize = 0,
    sending: [8192]u8 = undefined,
    assembler: wire.assembler.Assembler = undefined,
    transfer: channels.Transfer = undefined,
    streams: [8]?Slot = @splat(null),
    control_sequence: u32 = 0,
    busy: bool = false,
    closed: std.Io.Event = .unset,

    fn opened(_: *anyopaque) void {}
    fn received(ptr: *anyopaque, bytes: []const u8) !void {
        const self: *@This() = @ptrCast(@alignCast(ptr));
        try self.assembler.feed(bytes, .{ .context = self, .admit = admit, .delivered = delivered });
    }
    fn findStream(self: *@This(), id: u64) ?*Slot {
        for (&self.streams) |*s| {
            if (s.*) |*slot| if (slot.id == id) return slot;
        }
        return null;
    }
    fn clearStream(self: *@This(), id: u64) void {
        for (&self.streams) |*s| {
            if (s.*) |existing| if (existing.id == id) {
                s.* = null;
                break;
            };
        }
    }
    fn admit(ptr: *anyopaque, h: wire.frame.Header) !void {
        const self: *@This() = @ptrCast(@alignCast(ptr));
        if (h.stream != 0 and h.kind != .open) {
            const slot = self.findStream(h.stream) orelse return error.UnknownStream;
            try slot.st.accept(.client, h);
        }
    }
    fn delivered(ptr: *anyopaque, h: wire.frame.Header, payload: []const u8) !void {
        const self: *@This() = @ptrCast(@alignCast(ptr));
        var scratch: [2048]u8 = undefined;
        var w = wire.bytes.Writer{ .bytes = &scratch };
        switch (h.kind) {
            .hello => {
                _ = try wire.negotiation.Hello.read(payload);
                try (wire.negotiation.Welcome{
                    .features = self.cfg.features,
                    .domain = self.cfg.domain,
                    .server = 9,
                    .nonce = self.cfg.nonce,
                    .frame_bytes = 4096,
                    .receive_bytes = 4096,
                    .active_calls = 4,
                    .route_revision = @splat(0),
                }).write(&w);
                try self.queueControl(.welcome, scratch[0..w.offset]);
            },
            .authenticate => {
                _ = try wire.control.Authenticate.read(payload);
                try (wire.control.Authenticated{ .client = self.cfg.client_name, .revision = @splat(1) }).write(&w);
                try self.queueControl(.authenticated, scratch[0..w.offset]);
            },
            .open => {
                const open = try wire.negotiation.Open.read(payload);
                var placed: ?*Slot = null;
                for (&self.streams) |*s| {
                    if (s.* == null) {
                        s.* = .{
                            .id = h.stream,
                            .method = open.method,
                            .st = try wire.stream.Stream.init(h.stream, open.input_bytes, open.response_bytes, null),
                        };
                        placed = &s.*.?;
                        break;
                    }
                }
                const slot = placed orelse return error.TooManyStreams;
                try slot.st.accept(.client, h);
                try (wire.control.Ready{ .input_bytes = open.input_bytes }).write(&w);
                const ready = try slot.st.next(.server, .ready, @intCast(w.offset));
                try slot.st.accept(.server, ready);
                try slot.st.grantInput(open.input_bytes);
                try self.queueFrame(ready, scratch[0..w.offset]);
            },
            .input => {
                if (self.cfg.fail_on_mutate_marker) |marker| {
                    if (self.findStream(h.stream)) |slot| {
                        if (std.mem.indexOf(u8, payload, marker) != null) slot.server_fail = true;
                    }
                }
            },
            .finish_input => {
                const slot = self.findStream(h.stream) orelse return error.UnknownStream;
                switch (slot.method) {
                    .get_routes => {
                        try (wire.routing.Projection{ .revision = @splat(1), .routes = &.{} }).write(&w);
                        try self.finishWithBody(slot, scratch[0..w.offset]);
                    },
                    .begin_ingest => if (self.cfg.enable_ingest) {
                        try (wire.ingestion.Progress{
                            .handle = .{ .id = self.cfg.bulk_id, .epoch = 1 },
                            .append_slots = 4,
                            .decision = .accepted,
                            .phase = .open,
                            .failure = .none,
                            .pages = 0,
                            .received = 0,
                            .terminal = 0,
                            .succeeded = 0,
                            .pending_bytes = 0,
                            .chain = @splat(0),
                            .last_version = 0,
                            .next = 0,
                            .results = &.{},
                        }).write(&w);
                        try self.finishWithBody(slot, scratch[0..w.offset]);
                    } else self.channel.close(null),
                    .append_ingest => if (self.cfg.enable_ingest) {
                        try (wire.ingestion.Progress{
                            .handle = .{ .id = self.cfg.bulk_id, .epoch = 1 },
                            .append_slots = 4,
                            .decision = .accepted,
                            .phase = .open,
                            .failure = .none,
                            .pages = 1,
                            .received = 1,
                            .terminal = 0,
                            .succeeded = 0,
                            .pending_bytes = 64,
                            .chain = self.cfg.bulk_chain,
                            .last_version = 1,
                            .next = 0,
                            .results = &.{},
                        }).write(&w);
                        try self.finishWithBody(slot, scratch[0..w.offset]);
                    } else self.channel.close(null),
                    .seal_ingest => if (self.cfg.enable_ingest) {
                        // Seal accepted with `terminal < received` (`complete() == false`) so
                        // `POST /v1/bulk` enters Step 4 `get_ingest`!
                        try (wire.ingestion.Progress{
                            .handle = .{ .id = self.cfg.bulk_id, .epoch = 1 },
                            .append_slots = 4,
                            .decision = .accepted,
                            .phase = .sealed,
                            .failure = .none,
                            .pages = 1,
                            .received = 1,
                            .terminal = 0,
                            .succeeded = 0,
                            .pending_bytes = 64,
                            .chain = self.cfg.bulk_chain,
                            .last_version = 1,
                            .next = 0,
                            .results = &.{},
                        }).write(&w);
                        try self.finishWithBody(slot, scratch[0..w.offset]);
                    } else self.channel.close(null),
                    .mutate => {
                        if (slot.server_fail) {
                            var end_buf: [256]u8 = undefined;
                            var ew = wire.bytes.Writer{ .bytes = &end_buf };
                            try (wire.negotiation.End{
                                .status = .observation_failed,
                                .code = .internal_failure,
                                .detail = "simulated observation failure",
                            }).write(&ew);
                            const end_hdr = try slot.st.next(.server, .end, @intCast(ew.offset));
                            try slot.st.accept(.server, end_hdr);
                            try self.queueFrame(end_hdr, end_buf[0..ew.offset]);
                            self.clearStream(slot.id);
                        } else {
                            // Drop TCP mid-flight!
                            self.channel.close(null);
                        }
                    },
                    .get_ingest => self.channel.close(null),
                    else => self.channel.close(null),
                }
            },
            .credit, .cancel, .input_closed => {},
            else => return error.UnexpectedFrame,
        }
    }
    fn finishWithBody(self: *@This(), slot: *Slot, body: []const u8) !void {
        const res_hdr = try slot.st.next(.server, .result, @intCast(body.len));
        try slot.st.accept(.server, res_hdr);
        try self.queueFrame(res_hdr, body);
        var end_buf: [256]u8 = undefined;
        var ew = wire.bytes.Writer{ .bytes = &end_buf };
        try (wire.negotiation.End{ .status = .observed, .code = .ok }).write(&ew);
        const end_hdr = try slot.st.next(.server, .end, @intCast(ew.offset));
        try slot.st.accept(.server, end_hdr);
        try self.queueFrame(end_hdr, end_buf[0..ew.offset]);
        self.clearStream(slot.id);
    }
    fn queueControl(self: *@This(), kind: wire.frame.Kind, payload: []const u8) !void {
        const hdr = wire.frame.Header{ .kind = kind, .stream = 0, .sequence = self.control_sequence, .payload_bytes = @intCast(payload.len) };
        self.control_sequence += 1;
        try self.queueFrame(hdr, payload);
    }
    fn queueFrame(self: *@This(), hdr: wire.frame.Header, payload: []const u8) !void {
        const need = wire.frame.header_bytes + payload.len;
        if (self.pending_len + need > self.pending.len) return error.SendBufferFull;
        @memcpy(self.pending[self.pending_len .. self.pending_len + wire.frame.header_bytes], &try hdr.encode());
        @memcpy(self.pending[self.pending_len + wire.frame.header_bytes .. self.pending_len + need], payload);
        self.pending_len += need;
        try self.flushPending();
    }
    fn flushPending(self: *@This()) !void {
        if (self.busy or self.pending_len == 0) return;
        const len = self.pending_len;
        @memcpy(self.sending[0..len], self.pending[0..len]);
        self.pending_len = 0;
        self.busy = true;
        self.transfer = .{ .bytes = self.sending[0..len], .context = self, .finished = sent };
        var handle: ?*channels.Transfer = &self.transfer;
        try self.channel.send(&handle);
    }
    fn sent(ptr: *anyopaque, err: ?anyerror) void {
        const self: *@This() = @ptrCast(@alignCast(ptr));
        self.busy = false;
        if (err == null and self.pending_len != 0) self.flushPending() catch {};
    }
    fn writable(_: *anyopaque) void {}
    fn ended(ptr: *anyopaque, _: ?anyerror) void {
        const self: *@This() = @ptrCast(@alignCast(ptr));
        self.closed.set(std.testing.io);
    }
};

const DropPeerAcceptCtx = struct {
    const reactors = @import("../../runtime/reactor.zig");
    const tls = @import("../../net/tls.zig");
    const sockets = @import("../../net/socket.zig");
    const channels = @import("../../net/channel.zig");
    io: std.Io,
    root: *envs.Environment,
    driver: *reactors.Reactor,
    server_tls: tls.Context,
    listener: *std.Io.net.Server,
    cfg: DropPeerConfig,
    stopping: std.atomic.Value(bool) = .init(false),
    fn run(ctx: *@This()) void {
        while (!ctx.stopping.load(.acquire)) {
            const stream = ctx.listener.accept(ctx.io) catch return;
            if (ctx.stopping.load(.acquire)) {
                _ = std.c.close(stream.socket.handle);
                return;
            }
            const fd = stream.socket.handle;
            sockets.nonblocking(fd) catch {
                _ = std.c.close(fd);
                return;
            };
            var peer = DropPeerServer{ .cfg = ctx.cfg };
            peer.assembler = .{ .payload = &peer.input };
            peer.channel = channels.Channel.create(
                ctx.root,
                ctx.driver,
                fd,
                ctx.server_tls,
                null,
                false,
                .{ .receive_turn_bytes = 4096, .queued_send_bytes = 8192, .handshake_ns = 5 * std.time.ns_per_s },
                .{ .context = &peer, .opened = DropPeerServer.opened, .received = DropPeerServer.received, .writable = DropPeerServer.writable, .closed = DropPeerServer.ended },
            ) catch {
                _ = std.c.close(fd);
                return;
            };
            peer.channel.start();
            peer.closed.waitUncancelable(ctx.io);
            peer.channel.destroy() catch {};
        }
    }
};

fn runCheckedCommand(a: A, io: std.Io, argv: []const []const u8) !void {
    const res = try std.process.run(a, io, .{ .argv = argv });
    defer a.free(res.stdout);
    defer a.free(res.stderr);
    if (res.term != .exited or res.term.exited != 0) {
        std.debug.print("command failed ({s}):\nstdout: {s}\nstderr: {s}\n", .{ argv[0], res.stdout, res.stderr });
        return error.CommandFailed;
    }
}

fn compileCClientSmokeTest(a: A, io: std.Io, dir: std.Io.Dir, abs_lib_dir: []const u8) ![]u8 {
    const tmp_path = try dir.realPathFileAlloc(io, ".", a);
    defer a.free(tmp_path);
    const bin_path = try std.fs.path.join(a, &.{ tmp_path, "smoke_test" });
    errdefer a.free(bin_path);
    const rpath_flag = try std.fmt.allocPrint(a, "-Wl,-rpath,{s}", .{abs_lib_dir});
    defer a.free(rpath_flag);
    try runCheckedCommand(a, io, &.{
        "cc",
        "-std=c11",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-I",
        "zig-out/include",
        "bindings/c/smoke_test.c",
        "-L",
        abs_lib_dir,
        "-lburnish_client",
        rpath_flag,
        "-lpthread",
        "-o",
        bin_path,
    });
    return bin_path;
}


test "ClusterNode DX-1 SDK SearchBuilder, MutationBuilder, and Client sync convenience wrappers E2E" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const sdk = @import("../../client.zig");
    const max_u64 = std.math.maxInt(u64);

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var dir = std.testing.tmpDir(.{});
    defer dir.cleanup();

    var art_schema = model_schema.Schema.init(a);
    defer art_schema.deinit();
    _ = try art_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    _ = try art_schema.addField(.{ .name = "views", .type = .u64, .indexed = true, .stored = true, .fast = true });

    var author_schema = model_schema.Schema.init(a);
    defer author_schema.deinit();
    _ = try author_schema.addField(.{ .name = "name", .type = .text, .indexed = true, .stored = true });
    _ = try author_schema.addField(.{ .name = "rating", .type = .u64, .indexed = true, .stored = true, .fast = true });

    const art_refs = [_]source_schema.Reference{.{ .name = "by_author", .target_kind = "author" }};
    const domain: [16]u8 = @splat(0xD7);
    const creds = [_]gw_config.Credential{.{ .client = "admin", .token_sha256 = testTokenHash(), .management = true }};
    const voters = [_]t.NodeId{1};
    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "art", .range_first = 0, .range_last = max_u64, .voters = &voters, .schema = &art_schema, .references = &art_refs },
        .{ .shard_id = 201, .kind = "author", .range_first = 0, .range_last = max_u64, .voters = &voters, .schema = &author_schema },
    };
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .connections = 8,
        .call_budget = 8,
        .frame_bytes = 64 * 1024,
        .input_bytes = 512 * 1024,
        .response_bytes = 512 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
    };

    const node = try ClusterNode.create(root_env, dir.dir, .{
        .domain = domain,
        .node_id = 1,
        .peer_listen = loopback0,
        .meta_voters = &voters,
        .shards = &shard_specs,
        .credentials = &creds,
        .ingress = ingress_plan,
        .cpu_workers = 2,
        .data_heap_bytes = 32 * 1024 * 1024,
        .control_heap_bytes = 32 * 1024 * 1024,
        .native_heap_bytes = 32 * 1024 * 1024,
        .wal_segment_bytes = 256 * 1024,
        .body_part_bytes = 64 * 1024,
        .checkpoint_wal_bytes = 1024 * 1024,
        .tick_ms = 10,
    });
    defer node.destroy();
    try node.awaitReady(5 * std.time.ns_per_s);

    const client = try sdk.Client.create(a, io, .{
        .endpoint = .{ .host = "127.0.0.1", .port = node.clientAddress().getPort(), .server_name = "localhost" },
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = "test-secret",
        .expected_domain = domain,
        .expected_client = "admin",
        .heap_bytes = 4 << 20,
        .active_calls = 4,
        .frame_bytes = ingress_plan.frame_bytes,
        .worker_count = 1,
        .stack_bytes = try sdk.Client.stackBytes(1),
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
        .certificate_bytes = ingress_plan.certificate_bytes,
        .default_input_limit = 128 * 1024,
        .default_response_bytes = 256 * 1024,
        .default_deadline_ns = 10 * std.time.ns_per_s,
    });
    defer {
        client.close();
        client.join() catch {};
        client.destroy() catch {};
    }
    try client.awaitReady();

    // 1. `mutateJsonSync` + `MutationBuilder.buildJsonForClient` + `lookupSync` + `routesSync`.
    {
        const r_author = try client.mutateJsonSync(
            .{ .domain = domain, .operation = .put, .key = .{ .kind = "author", .key = "a1" } },
            "dx1-a1",
            "{\"fields\":{\"name\":\"grace hopper\",\"rating\":95}}",
            null,
        );
        defer r_author.release();
        try std.testing.expect(r_author.value() == .mutation and r_author.value().mutation == .applied);

        const mb = sdk.MutationBuilder.put(domain, "art", "art-1", "dx1-art-1").withExistence(.missing);
        var mreq: ?*sdk.Request = try mb.buildJsonForClient(
            client,
            "{\"fields\":{\"title\":\"burnish ergonomic sdk\",\"views\":120},\"references\":{\"by_author\":[{\"kind\":\"author\",\"key\":\"a1\"}]}}",
        );
        defer if (mreq) |r| r.release();
        const retained = try mreq.?.retain();
        defer retained.release();
        const r_art1 = try client.callSync(&mreq, null);
        defer r_art1.release();
        try std.testing.expect(r_art1.value() == .mutation and r_art1.value().mutation == .applied);

        const r_lookup = try client.lookupSync(retained, null);
        defer r_lookup.release();
        try std.testing.expect(r_lookup.value() == .lookup and r_lookup.value().lookup == .terminal);

        const r_art2 = try client.mutateJsonSync(
            .{ .domain = domain, .operation = .put, .key = .{ .kind = "art", .key = "art-2" } },
            "dx1-art-2",
            "{\"fields\":{\"title\":\"burnish second doc\",\"views\":200},\"references\":{\"by_author\":[{\"kind\":\"author\",\"key\":\"a1\"}]}}",
            null,
        );
        defer r_art2.release();
        try std.testing.expect(r_art2.value() == .mutation and r_art2.value().mutation == .applied);

        const r_routes = try client.routesSync(null, null);
        defer r_routes.release();
        try std.testing.expect(r_routes.value() == .routes and r_routes.value().routes.routes.len == 2);
    }

    // 2. `SearchBuilder` with Boolean query + Relation slot projection + Paging (`nextPageSync`/`closePageSync`).
    var sb = sdk.SearchBuilder.init(a);
    defer sb.deinit();
    try sb.addKind("art");
    {
        var qb = sdk.QueryBuilder.init(a);
        defer qb.deinit();
        const t1 = try qb.term("title", "burnish");
        const n1 = try qb.numericRange(.{ .field = "views", .min = .{ .u64 = 100 }, .max = .{ .u64 = 1000 } });
        const root = try qb.boolean(.{ .must = &.{ t1, n1 } });
        try sb.setQueryPlan(try qb.build(root));
    }
    var rating_slot: sdk.builder.SlotId = undefined;
    {
        var rb = sdk.RelationBuilder.init(a);
        defer rb.deinit();
        var av = sdk.AnalyticsBuilder.init(a);
        defer av.deinit();
        const f_rat = try av.field("rating", .u64);
        const p_rat = try av.project(f_rat.ref());
        const st = try rb.outgoing(null, "by_author", "author", null, try av.build());
        const ex = try rb.condExists(st, null);
        try rb.setRoot(ex);
        rating_slot = try rb.addSlot(.{ .stage = st, .projection = p_rat, .kind = .u64, .reducer = .max });
        try sb.setRelations(try rb.build());
    }
    {
        var ab = sdk.AnalyticsBuilder.init(a);
        defer ab.deinit();
        const f_views = try ab.field("views", .u64);
        try ab.orderByValue(f_views.ref(), true, false);
        _ = try ab.project(rating_slot.ref());
        try sb.setAnalytics(try ab.build());
    }
    sb.setMode(.fresh);
    sb.setLimit(1);
    sb.setPage(30 * std.time.ns_per_s);

    const p1 = try client.searchSync(try sb.build(), null);
    defer p1.release();
    try std.testing.expect(p1.value() == .search);
    try std.testing.expectEqual(@as(u64, 2), p1.value().search.count);
    try std.testing.expectEqual(@as(usize, 1), p1.value().search.hits.len);
    try std.testing.expectEqualStrings("art-2", p1.value().search.hits[0].key);
    try std.testing.expectEqual(@as(u64, 95), p1.value().search.hits[0].values[0].?.unsigned);

    const p2 = try client.nextPageSync(.{ .cursor = p1.value().search.page.?.cursor, .sequence = 2, .size = 1 }, null);
    defer p2.release();
    try std.testing.expect(p2.value() == .search);
    try std.testing.expectEqual(@as(usize, 1), p2.value().search.hits.len);
    try std.testing.expectEqualStrings("art-1", p2.value().search.hits[0].key);

    const closed = try client.closePageSync(p1.value().search.page.?.cursor, null);
    defer closed.release();
    try std.testing.expect(closed.value() == .page_closed);
}

test "ClusterNode METRICS-1 Prometheus /metrics and /healthz operational HTTP listener E2E" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const sdk = @import("../../client.zig");
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const env = try envs.Environment.create(a, io, null);
    defer env.destroy() catch unreachable;

    var schema = model_schema.Schema.init(a);
    defer schema.deinit();
    _ = try schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    _ = try schema.addField(.{ .name = "views", .type = .u64, .indexed = true, .stored = true, .fast = true });

    const domain: [16]u8 = @splat(0x73);
    const creds = [_]gw_config.Credential{.{
        .client = "metrics-client",
        .token_sha256 = testTokenHash(),
        .kinds = &.{"article"},
    }};
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .connections = 8,
        .call_budget = 8,
        .frame_bytes = 64 * 1024,
        .input_bytes = 512 * 1024,
        .response_bytes = 512 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
    };

    const node = try ClusterNode.create(env, tmp.dir, .{
        .domain = domain,
        .node_id = 1,
        .peer_listen = loopback0,
        .meta_voters = &.{1},
        .shards = &.{.{
            .shard_id = 10,
            .kind = "article",
            .range_first = 0,
            .range_last = std.math.maxInt(u64),
            .voters = &.{1},
            .schema = &schema,
        }},
        .credentials = &creds,
        .ingress = ingress_plan,
        .cpu_workers = 2,
        .data_heap_bytes = 64 * 1024 * 1024,
        .control_heap_bytes = 32 * 1024 * 1024,
        .native_heap_bytes = 64 * 1024 * 1024,
        .metrics_bind = loopback0,
    });
    defer node.destroy();
    try node.awaitReady(5 * std.time.ns_per_s);

    const maddr = node.metricsAddress() orelse return error.MissingMetricsAddress;
    try std.testing.expect(node.isReady());

    // 1. `/healthz` reports 200 OK JSON when node is ready.
    {
        const resp = try httpProbe(a, io, maddr, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
        defer a.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, resp, "\"ready\":true") != null);
        try std.testing.expect(std.mem.indexOf(u8, resp, "\"mounted_shards\":1") != null);
        try std.testing.expect(std.mem.indexOf(u8, resp, "\"total_shards\":1") != null);
    }

    // 2. Drive real SDK mutations, paged search, and a rejected error call.
    const client = try sdk.Client.create(a, io, .{
        .endpoint = .{ .host = "127.0.0.1", .port = node.clientAddress().getPort(), .server_name = "localhost" },
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = "test-secret",
        .expected_domain = domain,
        .expected_client = "metrics-client",
        .heap_bytes = 8 << 20,
        .active_calls = 4,
        .connections = 2,
        .frame_bytes = 64 * 1024,
        .worker_count = 1,
        .stack_bytes = try sdk.Client.stackBytes(1),
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
        .certificate_bytes = 64 << 10,
        .default_input_limit = 64 * 1024,
        .default_response_bytes = 128 * 1024,
        .default_deadline_ns = 5 * std.time.ns_per_s,
    });
    defer {
        client.close();
        client.join() catch {};
        client.destroy() catch {};
    }
    try client.awaitReady();

    {
        const r1 = try client.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = "m1" } }, "m-req-1", "{\"fields\":{\"title\":\"metrics one\",\"views\":10}}", null);
        defer r1.release();
        try std.testing.expect(r1.value() == .mutation and r1.value().mutation == .applied);
    }
    {
        const r2 = try client.mutateJsonSync(.{ .domain = domain, .operation = .put, .key = .{ .kind = "article", .key = "m2" } }, "m-req-2", "{\"fields\":{\"title\":\"metrics two\",\"views\":20}}", null);
        defer r2.release();
        try std.testing.expect(r2.value() == .mutation and r2.value().mutation == .applied);
    }

    // Open a paged search cursor (kept active across the scrape).
    var sb = sdk.SearchBuilder.init(a);
    defer sb.deinit();
    try sb.addKind("article");
    sb.setMode(.fresh);
    sb.setLimit(1);
    sb.setPage(30 * std.time.ns_per_s);
    const p1 = try client.searchSync(try sb.build(), null);
    defer p1.release();
    try std.testing.expect(p1.value() == .search and p1.value().search.count == 2);

    // Trigger one server-side error (forbidden kind) to verify `client_errors_total >= 1`.
    {
        var sb_bad = sdk.SearchBuilder.init(a);
        defer sb_bad.deinit();
        try sb_bad.addKind("secret_kind");
        sb_bad.setLimit(1);
        const bad_res = try client.searchSync(try sb_bad.build(), null);
        defer bad_res.release();
        try std.testing.expect(bad_res.value() == .failure);
    }

    // Verify unified soft-floor pool + 64 KiB worker ThreadCache are active on ClusterNode.
    const budget_mod = @import("../../runtime/budget.zig");
    try std.testing.expect(budget_mod.Budget.sharesPool(node.data_env, node.control_env));
    try std.testing.expect(budget_mod.Budget.sharesPool(node.data_env, node.native_env));
    try std.testing.expect(budget_mod.Budget.isCacheable(node.data_env));

    // Trigger one real heap budget denial exceeding the unified 160 MiB pool ceiling
    // (verifying always-on cold-path denial tracking without 3x double-counting).
    try std.testing.expectError(error.OutOfMemory, node.data_env.allocator.alloc(u8, 192 * 1024 * 1024));

    // 3. Scrape `GET /metrics` and verify exact non-zero Raft, WAL, shard, heap, denials, cursor, and request counters.
    {
        const resp = try httpProbe(a, io, maddr, "GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n");
        defer a.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, resp, "burnish_up 1\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, resp, "burnish_ready 1\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, resp, "burnish_total_live_docs 2\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, resp, "burnish_active_page_cursors 1\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, resp, "burnish_shard_is_leader{shard=\"10\",kind=\"article\"} 1\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, resp, "burnish_shard_leader_id{shard=\"10\",kind=\"article\"} 1\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, resp, "burnish_shard_live_docs{shard=\"10\",kind=\"article\"} 2\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, resp, "burnish_shard_topology_frozen{shard=\"10\",kind=\"article\"} 0\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, resp, "burnish_requests_total{category=\"mutate\"} 2\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, resp, "burnish_requests_total{category=\"search\"} 2\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, resp, "burnish_client_errors_total 1\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, resp, "burnish_heap_limit_bytes{pool=\"data\"} 67108864\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, resp, "burnish_budget_denials_total 1\n") != null);

        var det = try node.detailedMetrics(a);
        defer det.deinit(a);
        try std.testing.expectEqual(@as(usize, 1), det.shards.len);
        try std.testing.expect(det.summary.shared_wal_fsyncs >= 1);
        try std.testing.expectEqual(@as(u64, 1), det.summary.budget_denials);
        try std.testing.expect(det.shards[0].applied_index >= 2);
        try std.testing.expect(det.shards[0].native_parts >= 1);
    }

    // 4. Operational listener strictly rejects mutations & search paths (`405` / `404`).
    {
        const resp = try httpProbe(a, io, maddr, "POST /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n");
        defer a.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 405 Method Not Allowed\r\n"));
    }
    {
        const resp = try httpProbe(a, io, maddr, "GET /v1/entities/article/m1 HTTP/1.1\r\nHost: localhost\r\n\r\n");
        defer a.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 404 Not Found\r\n"));
    }

    const closed = try client.closePageSync(p1.value().search.page.?.cursor, null);
    defer closed.release();
    try std.testing.expect(closed.value() == .page_closed);
}

test "ClusterNode METRICS-1 /healthz returns 503 and burnish_ready 0 when Raft group lacks quorum leader" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const env = try envs.Environment.create(a, io, null);
    defer env.destroy() catch unreachable;

    var schema = model_schema.Schema.init(a);
    defer schema.deinit();
    _ = try schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });

    const domain: [16]u8 = @splat(0x74);
    const creds = [_]gw_config.Credential{.{
        .client = "metrics-client",
        .token_sha256 = testTokenHash(),
        .kinds = &.{"article"},
    }};
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .connections = 4,
        .call_budget = 4,
        .frame_bytes = 64 * 1024,
        .input_bytes = 256 * 1024,
        .response_bytes = 256 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
    };

    // 2-voter Raft group with peer 2 offline => cannot reach quorum => leader == 0 => not ready.
    const node = try ClusterNode.create(env, tmp.dir, .{
        .domain = domain,
        .node_id = 1,
        .peer_listen = loopback0,
        .meta_voters = &.{ 1, 2 },
        .shards = &.{.{
            .shard_id = 10,
            .kind = "article",
            .range_first = 0,
            .range_last = std.math.maxInt(u64),
            .voters = &.{ 1, 2 },
            .schema = &schema,
        }},
        .credentials = &creds,
        .ingress = ingress_plan,
        .cpu_workers = 1,
        .data_heap_bytes = 32 * 1024 * 1024,
        .control_heap_bytes = 16 * 1024 * 1024,
        .native_heap_bytes = 32 * 1024 * 1024,
        .metrics_bind = loopback0,
    });
    defer node.destroy();

    const maddr = node.metricsAddress() orelse return error.MissingMetricsAddress;
    try std.testing.expect(!node.isReady());

    {
        const resp = try httpProbe(a, io, maddr, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
        defer a.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 503 Service Unavailable\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, resp, "\"ready\":false") != null);
    }
    {
        const resp = try httpProbe(a, io, maddr, "GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n");
        defer a.free(resp);
        try std.testing.expect(std.mem.startsWith(u8, resp, "HTTP/1.1 200 OK\r\n"));
        try std.testing.expect(std.mem.indexOf(u8, resp, "burnish_ready 0\n") != null);
    }
}

test "ClusterNode DX-2 burnish-http REST/JSON Gateway full E2E (PUT/PATCH/DELETE/CAS/bulk/DSL/join/paging/metrics/security/concurrency)" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const max_u64 = std.math.maxInt(u64);

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var dir = std.testing.tmpDir(.{});
    defer dir.cleanup();

    var art_schema = model_schema.Schema.init(a);
    defer art_schema.deinit();
    _ = try art_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    _ = try art_schema.addField(.{ .name = "views", .type = .u64, .indexed = true, .stored = true, .fast = true });

    var author_schema = model_schema.Schema.init(a);
    defer author_schema.deinit();
    _ = try author_schema.addField(.{ .name = "name", .type = .text, .indexed = true, .stored = true });
    _ = try author_schema.addField(.{ .name = "rating", .type = .u64, .indexed = true, .stored = true, .fast = true });

    const art_refs = [_]source_schema.Reference{.{ .name = "by_author", .target_kind = "author" }};
    const domain: [16]u8 = @splat(0x5A);
    const creds = [_]gw_config.Credential{.{ .client = "http-adapter", .token_sha256 = testTokenHash(), .management = true }};
    const voters = [_]t.NodeId{1};
    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "art", .range_first = 0, .range_last = max_u64, .voters = &voters, .schema = &art_schema, .references = &art_refs },
        .{ .shard_id = 201, .kind = "author", .range_first = 0, .range_last = max_u64, .voters = &voters, .schema = &author_schema },
    };
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .connections = 8,
        .call_budget = 16,
        .frame_bytes = 64 * 1024,
        .input_bytes = 512 * 1024,
        .response_bytes = 512 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
    };

    const node = try ClusterNode.create(root_env, dir.dir, .{
        .domain = domain,
        .node_id = 1,
        .peer_listen = loopback0,
        .meta_voters = &voters,
        .shards = &shard_specs,
        .credentials = &creds,
        .ingress = ingress_plan,
        .cpu_workers = 2,
        .data_heap_bytes = 32 * 1024 * 1024,
        .control_heap_bytes = 32 * 1024 * 1024,
        .native_heap_bytes = 32 * 1024 * 1024,
        .wal_segment_bytes = 256 * 1024,
        .body_part_bytes = 64 * 1024,
        .checkpoint_wal_bytes = 1024 * 1024,
        .tick_ms = 10,
    });
    defer node.destroy();
    try node.awaitReady(5 * std.time.ns_per_s);

    // Write credential to a file inside tmpDir to verify `--credential-file`.
    try dir.dir.writeFile(io, .{ .sub_path = "cred.txt", .data = "test-secret\n" });
    const cred_path = try dir.dir.realPathFileAlloc(io, "cred.txt", a);
    defer a.free(cred_path);

    // Spawn the real standalone `zig-out/bin/burnish-http` binary (built over `burnish_client` SDK ONLY).
    var ep_buf: [64]u8 = undefined;
    const ep_arg = try std.fmt.bufPrint(&ep_buf, "127.0.0.1:{d}", .{node.clientAddress().getPort()});
    var child = try std.process.spawn(io, .{
        .argv = &.{
            "zig-out/bin/burnish-http",
            "--listen",
            "127.0.0.1:0",
            "--endpoint",
            ep_arg,
            "--server-name",
            "localhost",
            "--trust",
            "testdata/client-tls/localhost.pem",
            "--credential-file",
            cred_path,
            "--expected-client",
            "http-adapter",
            "--workers",
            "4",
            "--active-calls",
            "16",
            "--connections",
            "4",
            "--input-limit-bytes",
            "2048",
            "--max-body-bytes",
            "262144",
        },
        .stdout = .pipe,
        .stderr = .ignore,
    });
    var child_waited = false;
    defer if (!child_waited) child.kill(io);

    // Read `ready http=127.0.0.1:<port>\n` line from child stdout (retrying `EINTR`).
    var line_buf: [256]u8 = undefined;
    var line_len: usize = 0;
    const stdout_fd = child.stdout.?.handle;
    while (line_len < line_buf.len) {
        const n = std.c.read(stdout_fd, line_buf[line_len .. line_len + 1].ptr, 1);
        if (n < 0) {
            if (std.posix.errno(n) == .INTR) continue;
            break;
        }
        if (n == 0) break;
        line_len += 1;
        if (line_buf[line_len - 1] == '\n') break;
    }
    const ready_line = std.mem.trimEnd(u8, line_buf[0..line_len], "\r\n");
    const prefix = "ready http=127.0.0.1:";
    try std.testing.expect(std.mem.startsWith(u8, ready_line, prefix));
    const http_port = try std.fmt.parseInt(u16, ready_line[prefix.len..], 10);
    const gaddr = try std.Io.net.IpAddress.parse("127.0.0.1", http_port);

    // 1. Healthz (GET + HEAD body suppression), status, routes
    var healthz_len: usize = 0;
    {
        const r = try httpRequest(a, io, gaddr, "GET", "/healthz", "", "");
        defer {
            a.free(r.headers);
            a.free(r.body);
        }
        try std.testing.expectEqual(@as(u16, 200), r.status);
        try std.testing.expect(std.mem.indexOf(u8, r.body, "\"ready\":true") != null);
        try std.testing.expect(std.mem.indexOf(u8, r.body, "\"version\":\"") != null);
        healthz_len = r.body.len;
    }
    {
        const rh = try httpRequest(a, io, gaddr, "HEAD", "/healthz", "", "");
        defer {
            a.free(rh.headers);
            a.free(rh.body);
        }
        try std.testing.expectEqual(@as(u16, 200), rh.status);
        try std.testing.expectEqual(@as(usize, 0), rh.body.len);
        var cl_buf: [64]u8 = undefined;
        const expected_cl = try std.fmt.bufPrint(&cl_buf, "Content-Length: {d}\r\n", .{healthz_len});
        try std.testing.expect(std.mem.indexOf(u8, rh.headers, expected_cl) != null);
    }
    {
        const r = try httpRequest(a, io, gaddr, "GET", "/v1/status", "", "");
        defer {
            a.free(r.headers);
            a.free(r.body);
        }
        try std.testing.expectEqual(@as(u16, 200), r.status);
        try std.testing.expect(std.mem.indexOf(u8, r.body, "\"ready\":true") != null);
        try std.testing.expect(std.mem.indexOf(u8, r.body, "\"domain\":") != null);
    }
    {
        const r = try httpRequest(a, io, gaddr, "GET", "/v1/routes", "", "");
        defer {
            a.free(r.headers);
            a.free(r.body);
        }
        try std.testing.expectEqual(@as(u16, 200), r.status);
        try std.testing.expect(std.mem.indexOf(u8, r.body, "\"kind\":\"art\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, r.body, "\"kind\":\"author\"") != null);
    }

    // 2. PUT author with Idempotency-Key + idempotent replay + If-None-Match 409
    var auth_rev: ?[]u8 = null;
    defer if (auth_rev) |rv| a.free(rv);
    {
        const r1 = try httpRequest(a, io, gaddr, "PUT", "/v1/entities/author/auth-1", "Idempotency-Key: http-put-a1\r\n", "{\"fields\":{\"name\":\"Ada Lovelace\",\"rating\":95}}");
        defer {
            a.free(r1.headers);
            a.free(r1.body);
        }
        try std.testing.expectEqual(@as(u16, 200), r1.status);
        try std.testing.expect(std.mem.indexOf(u8, r1.body, "\"status\":\"applied\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, r1.body, "\"request_key\":\"http-put-a1\"") != null);
        var p = try std.json.parseFromSlice(std.json.Value, a, r1.body, .{ .allocate = .alloc_always });
        defer p.deinit();
        auth_rev = try a.dupe(u8, p.value.object.get("entity").?.object.get("revision").?.string);

        // Idempotent replay with same key returns exact same revision.
        const r2 = try httpRequest(a, io, gaddr, "PUT", "/v1/entities/author/auth-1", "Idempotency-Key: http-put-a1\r\n", "{\"fields\":{\"name\":\"Ada Lovelace\",\"rating\":95}}");
        defer {
            a.free(r2.headers);
            a.free(r2.body);
        }
        try std.testing.expectEqual(@as(u16, 200), r2.status);
        try std.testing.expect(std.mem.indexOf(u8, r2.body, auth_rev.?) != null);

        // Conditional create with If-None-Match: * rejects with 409 Conflict.
        const r3 = try httpRequest(a, io, gaddr, "PUT", "/v1/entities/author/auth-1", "Idempotency-Key: http-put-a1-dup\r\nIf-None-Match: *\r\n", "{\"fields\":{\"name\":\"Other\",\"rating\":10}}");
        defer {
            a.free(r3.headers);
            a.free(r3.body);
        }
        try std.testing.expectEqual(@as(u16, 409), r3.status);
        try std.testing.expect(std.mem.indexOf(u8, r3.body, "\"rejection\":\"already_present\"") != null);
    }

    // 3. PUT without Idempotency-Key generates & returns request_key + PATCH with If-Match CAS
    var art1_rev: ?[]u8 = null;
    defer if (art1_rev) |rv| a.free(rv);
    {
        const r1 = try httpRequest(a, io, gaddr, "PUT", "/v1/entities/art/art-1", "", "{\"fields\":{\"title\":\"zig search intro\",\"views\":50},\"references\":{\"by_author\":[{\"kind\":\"author\",\"key\":\"auth-1\"}]}}");
        defer {
            a.free(r1.headers);
            a.free(r1.body);
        }
        try std.testing.expectEqual(@as(u16, 200), r1.status);
        var p = try std.json.parseFromSlice(std.json.Value, a, r1.body, .{ .allocate = .alloc_always });
        defer p.deinit();
        try std.testing.expect(p.value.object.get("request_key").?.string.len == 32);
        art1_rev = try a.dupe(u8, p.value.object.get("entity").?.object.get("revision").?.string);

        const hdrs = try std.fmt.allocPrint(a, "Idempotency-Key: patch-1\r\nIf-Match: \"{s}\"\r\n", .{art1_rev.?});
        defer a.free(hdrs);
        const r2 = try httpRequest(a, io, gaddr, "PATCH", "/v1/entities/art/art-1", hdrs, "{\"fields\":{\"views\":150}}");
        defer {
            a.free(r2.headers);
            a.free(r2.body);
        }
        try std.testing.expectEqual(@as(u16, 200), r2.status);

        // Stale revision fails CAS with 409 revision_mismatch.
        const stale_hdrs = try std.fmt.allocPrint(a, "Idempotency-Key: patch-2\r\nIf-Match: \"{s}\"\r\n", .{art1_rev.?});
        defer a.free(stale_hdrs);
        const r3 = try httpRequest(a, io, gaddr, "PATCH", "/v1/entities/art/art-1", stale_hdrs, "{\"fields\":{\"views\":175}}");
        defer {
            a.free(r3.headers);
            a.free(r3.body);
        }
        try std.testing.expectEqual(@as(u16, 409), r3.status);
        try std.testing.expect(std.mem.indexOf(u8, r3.body, "\"rejection\":\"revision_mismatch\"") != null);
    }

    // 4. Bulk ingest via POST /v1/bulk with explicit `id` + idempotent replay after `seal`
    {
        const bulk_body =
            \\{
            \\  "id": "0102030405060708090a0b0c0d0e0f10",
            \\  "kinds": ["art"],
            \\  "items": [
            \\    {"op": "put", "kind": "art", "key": "art-2", "fields": {"title": "zig distributed search", "views": 300}, "references": {"by_author": [{"kind": "author", "key": "auth-1"}]}},
            \\    {"op": "put", "kind": "art", "key": "art-3", "fields": {"title": "zig hybrid ann", "views": 200}, "references": {"by_author": [{"kind": "author", "key": "auth-1"}]}}
            \\  ]
            \\}
        ;
        const rb = try httpRequest(a, io, gaddr, "POST", "/v1/bulk", "", bulk_body);
        defer {
            a.free(rb.headers);
            a.free(rb.body);
        }
        try std.testing.expectEqual(@as(u16, 200), rb.status);
        try std.testing.expect(std.mem.indexOf(u8, rb.body, "\"complete\":true") != null);
        try std.testing.expect(std.mem.indexOf(u8, rb.body, "\"succeeded\":2") != null);
        try std.testing.expect(std.mem.indexOf(u8, rb.headers, "X-Request-Key: 0102030405060708090a0b0c0d0e0f10\r\n") != null);

        // Idempotent replay with same explicit `id` after `seal` returns 200 (not 400).
        const rb2 = try httpRequest(a, io, gaddr, "POST", "/v1/bulk", "", bulk_body);
        defer {
            a.free(rb2.headers);
            a.free(rb2.body);
        }
        try std.testing.expectEqual(@as(u16, 200), rb2.status);
        try std.testing.expect(std.mem.indexOf(u8, rb2.body, "\"phase\":\"sealed\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, rb2.body, "\"complete\":true") != null);
    }

    // 5. Nested JSON DSL Search + Relation Join + Slot Projection + Paging (page 1 -> page 2 -> close)
    var cursor_hex: ?[]u8 = null;
    defer if (cursor_hex) |c| a.free(c);
    {
        const search_body =
            \\{
            \\  "kinds": ["art"],
            \\  "query": {
            \\    "and": [
            \\      {"term": {"field": "title", "value": "zig"}},
            \\      {"range": {"field": "views", "gte": 100, "lte": 500}},
            \\      {"relation": {"as": "author", "field": "by_author", "direction": "outgoing", "targets": ["author"]}}
            \\    ]
            \\  },
            \\  "sort": [{"by": {"field": "views"}, "order": "desc"}],
            \\  "select": {"author_rating": {"rel": "author", "reduce": "max", "field": "rating"}},
            \\  "mode": "fresh",
            \\  "limit": 1,
            \\  "page": {"lifetime_ms": 30000}
            \\}
        ;
        const rs1 = try httpRequest(a, io, gaddr, "POST", "/v1/search", "", search_body);
        defer {
            a.free(rs1.headers);
            a.free(rs1.body);
        }
        try std.testing.expectEqual(@as(u16, 200), rs1.status);
        var p1 = try std.json.parseFromSlice(std.json.Value, a, rs1.body, .{ .allocate = .alloc_always });
        defer p1.deinit();
        try std.testing.expectEqual(@as(i64, 3), p1.value.object.get("count").?.integer);
        const hit0 = p1.value.object.get("hits").?.array.items[0].object;
        try std.testing.expectEqualStrings("art-2", hit0.get("key").?.string);
        try std.testing.expectEqual(@as(i64, 95), hit0.get("values").?.object.get("author_rating").?.integer);
        cursor_hex = try a.dupe(u8, p1.value.object.get("page").?.object.get("cursor").?.string);

        // Next page (sequence 2)
        const next_body = try std.fmt.allocPrint(a, "{{\"cursor\":\"{s}\",\"sequence\":2,\"size\":1}}", .{cursor_hex.?});
        defer a.free(next_body);
        const rs2 = try httpRequest(a, io, gaddr, "POST", "/v1/pages/next", "", next_body);
        defer {
            a.free(rs2.headers);
            a.free(rs2.body);
        }
        try std.testing.expectEqual(@as(u16, 200), rs2.status);
        try std.testing.expect(std.mem.indexOf(u8, rs2.body, "\"key\":\"art-3\"") != null);

        // Close page
        const close_body = try std.fmt.allocPrint(a, "{{\"cursor\":\"{s}\"}}", .{cursor_hex.?});
        defer a.free(close_body);
        const rc = try httpRequest(a, io, gaddr, "POST", "/v1/pages/close", "", close_body);
        defer {
            a.free(rc.headers);
            a.free(rc.body);
        }
        try std.testing.expectEqual(@as(u16, 200), rc.status);
        try std.testing.expect(std.mem.indexOf(u8, rc.body, "\"closed\":true") != null);
    }

    // 6. DELETE entity + verify count drops to 2 + hybrid `window` RRF search
    {
        const rd = try httpRequest(a, io, gaddr, "DELETE", "/v1/entities/art/art-1", "Idempotency-Key: del-art-1\r\n", "");
        defer {
            a.free(rd.headers);
            a.free(rd.body);
        }
        try std.testing.expectEqual(@as(u16, 200), rd.status);
        try std.testing.expect(std.mem.indexOf(u8, rd.headers, "X-Request-Key: del-art-1\r\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, rd.body, "\"present\":false") != null);

        const rs = try httpRequest(a, io, gaddr, "POST", "/v1/search", "", "{\"kinds\":[\"art\"],\"query\":\"match_all\",\"mode\":\"fresh\",\"limit\":10}");
        defer {
            a.free(rs.headers);
            a.free(rs.body);
        }
        try std.testing.expectEqual(@as(u16, 200), rs.status);
        try std.testing.expect(std.mem.indexOf(u8, rs.body, "\"count\":2") != null);

        // Hybrid candidate_window RRF search via HTTP JSON DSL
        const win_body =
            \\{
            \\  "kinds": ["art"],
            \\  "retrieve": {
            \\    "branches": [
            \\      {"lexical": {"term": {"field": "title", "value": "zig"}}, "size": 10, "weight": 1.0},
            \\      {"lexical": {"term": {"field": "title", "value": "ann"}}, "size": 10, "weight": 2.0}
            \\    ],
            \\    "fuse": {"rrf": 60.0},
            \\    "size": 10
            \\  },
            \\  "mode": "fresh",
            \\  "limit": 5
            \\}
        ;
        const rw = try httpRequest(a, io, gaddr, "POST", "/v1/search", "", win_body);
        defer {
            a.free(rw.headers);
            a.free(rw.body);
        }
        try std.testing.expectEqual(@as(u16, 200), rw.status);
        try std.testing.expect(std.mem.indexOf(u8, rw.body, "\"window\":{\"candidates\":") != null);
        try std.testing.expect(std.mem.indexOf(u8, rw.body, "\"key\":\"art-3\"") != null);
    }

    // 6b. Explicit Ingest Session Lifecycle: begin -> append -> get -> seal, plus cancel
    {
        const rbeg = try httpRequest(a, io, gaddr, "POST", "/v1/ingest/begin", "", "{\"kinds\":[\"art\"]}");
        defer {
            a.free(rbeg.headers);
            a.free(rbeg.body);
        }
        try std.testing.expectEqual(@as(u16, 200), rbeg.status);
        var pb = try std.json.parseFromSlice(std.json.Value, a, rbeg.body, .{ .allocate = .alloc_always });
        defer pb.deinit();
        const sid_hex = pb.value.object.get("handle").?.object.get("id").?.string;
        const sepoch = pb.value.object.get("handle").?.object.get("epoch").?.integer;

        const ap_body = try std.fmt.allocPrint(
            a,
            "{{\"id\":\"{s}\",\"epoch\":{d},\"page\":0,\"first\":0,\"items\":[{{\"op\":\"put\",\"kind\":\"art\",\"key\":\"art-4\",\"fields\":{{\"title\":\"zig explicit ingest\",\"views\":400}}}}]}}",
            .{ sid_hex, sepoch },
        );
        defer a.free(ap_body);
        const rap = try httpRequest(a, io, gaddr, "POST", "/v1/ingest/append", "", ap_body);
        defer {
            a.free(rap.headers);
            a.free(rap.body);
        }
        try std.testing.expectEqual(@as(u16, 200), rap.status);
        var pap = try std.json.parseFromSlice(std.json.Value, a, rap.body, .{ .allocate = .alloc_always });
        defer pap.deinit();
        const chain_hex = pap.value.object.get("chain").?.string;

        const get_path = try std.fmt.allocPrint(a, "/v1/ingest/{s}?from=0", .{sid_hex});
        defer a.free(get_path);
        const rget = try httpRequest(a, io, gaddr, "GET", get_path, "", "");
        defer {
            a.free(rget.headers);
            a.free(rget.body);
        }
        try std.testing.expectEqual(@as(u16, 200), rget.status);
        try std.testing.expect(std.mem.indexOf(u8, rget.body, "\"received\":1") != null);

        const seal_body = try std.fmt.allocPrint(
            a,
            "{{\"id\":\"{s}\",\"epoch\":{d},\"pages\":1,\"items\":1,\"digest\":\"{s}\"}}",
            .{ sid_hex, sepoch, chain_hex },
        );
        defer a.free(seal_body);
        const rseal = try httpRequest(a, io, gaddr, "POST", "/v1/ingest/seal", "", seal_body);
        defer {
            a.free(rseal.headers);
            a.free(rseal.body);
        }
        try std.testing.expectEqual(@as(u16, 200), rseal.status);
        try std.testing.expect(std.mem.indexOf(u8, rseal.body, "\"complete\":true") != null);

        // Separate begin -> cancel lifecycle
        const rbeg2 = try httpRequest(a, io, gaddr, "POST", "/v1/ingest/begin", "", "{\"kinds\":[\"art\"]}");
        defer {
            a.free(rbeg2.headers);
            a.free(rbeg2.body);
        }
        try std.testing.expectEqual(@as(u16, 200), rbeg2.status);
        var pb2 = try std.json.parseFromSlice(std.json.Value, a, rbeg2.body, .{ .allocate = .alloc_always });
        defer pb2.deinit();
        const cancel_body = try std.fmt.allocPrint(
            a,
            "{{\"id\":\"{s}\",\"epoch\":{d}}}",
            .{ pb2.value.object.get("handle").?.object.get("id").?.string, pb2.value.object.get("handle").?.object.get("epoch").?.integer },
        );
        defer a.free(cancel_body);
        const rcan = try httpRequest(a, io, gaddr, "POST", "/v1/ingest/cancel", "", cancel_body);
        defer {
            a.free(rcan.headers);
            a.free(rcan.body);
        }
        try std.testing.expectEqual(@as(u16, 200), rcan.status);
        try std.testing.expect(std.mem.indexOf(u8, rcan.body, "\"phase\":\"cancelled\"") != null);
    }

    // 6c. Multi-page POST /v1/bulk (exceeds `--input-limit-bytes 2048` -> forces 2+ pages flushed & sealed)
    {
        var body_w: std.Io.Writer.Allocating = .init(a);
        defer body_w.deinit();
        try body_w.writer.writeAll("{\"kinds\":[\"art\"],\"items\":[");
        for (0..20) |i| {
            if (i != 0) try body_w.writer.writeByte(',');
            try body_w.writer.print(
                "{{\"op\":\"put\",\"kind\":\"art\",\"key\":\"mp-{d}\",\"fields\":{{\"title\":\"multipage zig payload item {d} padding text for page split\",\"views\":{d}}}}}",
                .{ i, i, 1000 + i },
            );
        }
        try body_w.writer.writeAll("]}");
        const rmp = try httpRequest(a, io, gaddr, "POST", "/v1/bulk", "", body_w.written());
        defer {
            a.free(rmp.headers);
            a.free(rmp.body);
        }
        try std.testing.expectEqual(@as(u16, 200), rmp.status);
        var pmp = try std.json.parseFromSlice(std.json.Value, a, rmp.body, .{ .allocate = .alloc_always });
        defer pmp.deinit();
        try std.testing.expect(pmp.value.object.get("complete").?.bool);
        try std.testing.expectEqual(@as(i64, 20), pmp.value.object.get("succeeded").?.integer);
        try std.testing.expect(pmp.value.object.get("pages").?.integer >= 2);

        // Partial-commit ephemeral bulk: Page 0 commits durably, then a later item exceeds
        // `--input-limit-bytes 2048` (`413 item_too_large`). Even though the gateway cancels
        // the ephemeral session cleanly (flushing buffered bulk docs so subsequent `fresh` search
        // succeeds), it MUST still report `"outcome_unknown":true` and `X-Outcome-Unknown: true`
        // because Page 0 was already durably committed to Shard-Raft WAL.
        var partial_w: std.Io.Writer.Allocating = .init(a);
        defer partial_w.deinit();
        try partial_w.writer.writeAll("{\"kinds\":[\"art\"],\"items\":[");
        for (0..12) |i| {
            try partial_w.writer.print(
                "{{\"op\":\"put\",\"kind\":\"art\",\"key\":\"part-{d}\",\"fields\":{{\"title\":\"partial page zero item {d} padding text for flush\",\"views\":{d}}}}},",
                .{ i, i, 2000 + i },
            );
        }
        try partial_w.writer.writeAll("{\"op\":\"put\",\"kind\":\"art\",\"key\":\"part-huge\",\"fields\":{\"title\":\"");
        for (0..2400) |_| try partial_w.writer.writeByte('z');
        try partial_w.writer.writeAll("\",\"views\":9999}}]}");

        const rpart = try httpRequest(a, io, gaddr, "POST", "/v1/bulk", "", partial_w.written());
        defer {
            a.free(rpart.headers);
            a.free(rpart.body);
        }
        try std.testing.expectEqual(@as(u16, 413), rpart.status);
        try std.testing.expect(std.mem.indexOf(u8, rpart.body, "\"outcome_unknown\":true") != null);
        try std.testing.expect(std.mem.indexOf(u8, rpart.body, "\"request_key\":\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, rpart.headers, "X-Outcome-Unknown: true\r\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, rpart.headers, "X-Request-Key: ") != null);

        // Verify buffered bulk docs were flushed by `cancelIngestConfirmed` (fresh search completes cleanly)
        // and Page 0 items are indeed committed (`count > 23`).
        const rcheck = try httpRequest(a, io, gaddr, "POST", "/v1/search", "", "{\"kinds\":[\"art\"],\"query\":\"match_all\",\"mode\":\"fresh\",\"limit\":1}");
        defer {
            a.free(rcheck.headers);
            a.free(rcheck.body);
        }
        try std.testing.expectEqual(@as(u16, 200), rcheck.status);
        var pchk = try std.json.parseFromSlice(std.json.Value, a, rcheck.body, .{ .allocate = .alloc_always });
        defer pchk.deinit();
        try std.testing.expect(pchk.value.object.get("count").?.integer > 23);
    }

    // 7. Security, RFC 9110/9112 & strict JSON matrix
    {
        const rimp = try httpRequest(a, io, gaddr, "GET", "/v1/status", "X-Impersonate: root\r\n", "");
        defer {
            a.free(rimp.headers);
            a.free(rimp.body);
        }
        try std.testing.expectEqual(@as(u16, 400), rimp.status);
        try std.testing.expect(std.mem.indexOf(u8, rimp.body, "impersonation_forbidden") != null);
    }
    {
        const rconf = try httpRequest(a, io, gaddr, "PUT", "/v1/entities/art/art-x", "If-Match: *\r\nIf-None-Match: *\r\n", "{\"fields\":{\"title\":\"x\",\"views\":1}}");
        defer {
            a.free(rconf.headers);
            a.free(rconf.body);
        }
        try std.testing.expectEqual(@as(u16, 400), rconf.status);
        try std.testing.expect(std.mem.indexOf(u8, rconf.body, "conflicting_conditional_headers") != null);
    }
    {
        // Quoted wildcard `If-Match: "*"` is rejected per RFC 9110 §13.1.1.
        const rq = try httpRequest(a, io, gaddr, "PUT", "/v1/entities/art/art-x", "If-Match: \"*\"\r\n", "{\"fields\":{\"title\":\"x\",\"views\":1}}");
        defer {
            a.free(rq.headers);
            a.free(rq.body);
        }
        try std.testing.expectEqual(@as(u16, 400), rq.status);
        try std.testing.expect(std.mem.indexOf(u8, rq.body, "invalid_if_match") != null);
    }
    {
        // Invalid UTF-8 percent-encoded entity key rejected with 400.
        const rutf = try httpRequest(a, io, gaddr, "PUT", "/v1/entities/art/%FF%FE", "", "{\"fields\":{\"title\":\"x\",\"views\":1}}");
        defer {
            a.free(rutf.headers);
            a.free(rutf.body);
        }
        try std.testing.expectEqual(@as(u16, 400), rutf.status);
        try std.testing.expect(std.mem.indexOf(u8, rutf.body, "invalid_entity_key") != null);
    }
    {
        // Duplicate JSON keys rejected in `/v1/bulk` identically to `/v1/entities`.
        const rdup = try httpRequest(a, io, gaddr, "POST", "/v1/bulk", "", "{\"items\":[{\"op\":\"put\",\"kind\":\"art\",\"key\":\"dup-1\",\"fields\":{\"views\":1,\"views\":2}}]}");
        defer {
            a.free(rdup.headers);
            a.free(rdup.body);
        }
        try std.testing.expectEqual(@as(u16, 400), rdup.status);
        try std.testing.expect(std.mem.indexOf(u8, rdup.body, "duplicate_field") != null);
    }
    {
        // Raw TCP RFC 9110/9112 wire tests: `+2` Content-Length (400), Transfer-Encoding (501), HTTP/2.0 (505), Expect: 100-continue.
        const RawCheck = struct {
            fn sendAndRead(alloc: A, io_ctx: std.Io, addr: std.Io.net.IpAddress, raw_req: []const u8) ![]u8 {
                var conn = try addr.connect(io_ctx, .{ .mode = .stream });
                defer conn.close(io_ctx);
                var wb: [512]u8 = undefined;
                var w = conn.writer(io_ctx, &wb);
                try w.interface.writeAll(raw_req);
                try w.interface.flush();
                var out: std.ArrayList(u8) = .empty;
                errdefer out.deinit(alloc);
                var rb: [1024]u8 = undefined;
                var r = conn.reader(io_ctx, &rb);
                var tmp: [1024]u8 = undefined;
                while (true) {
                    const n = try r.interface.readSliceShort(&tmp);
                    if (n == 0) break;
                    try out.appendSlice(alloc, tmp[0..n]);
                }
                return out.toOwnedSlice(alloc);
            }
        };
        const r_plus = try RawCheck.sendAndRead(a, io, gaddr, "POST /v1/search HTTP/1.1\r\nHost: localhost\r\nContent-Length: +2\r\n\r\n{}");
        defer a.free(r_plus);
        try std.testing.expect(std.mem.startsWith(u8, r_plus, "HTTP/1.1 400 "));

        const r_te = try RawCheck.sendAndRead(a, io, gaddr, "POST /v1/search HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n");
        defer a.free(r_te);
        try std.testing.expect(std.mem.startsWith(u8, r_te, "HTTP/1.1 501 "));

        const r_h2 = try RawCheck.sendAndRead(a, io, gaddr, "GET /healthz HTTP/2.0\r\nHost: localhost\r\n\r\n");
        defer a.free(r_h2);
        try std.testing.expect(std.mem.startsWith(u8, r_h2, "HTTP/1.1 505 "));

        // `Expect: 100-continue`: server replies `100 Continue` before client transmits body.
        {
            var conn = try gaddr.connect(io, .{ .mode = .stream });
            defer conn.close(io);
            var wb: [512]u8 = undefined;
            var w = conn.writer(io, &wb);
            const payload = "{\"kinds\":[\"art\"],\"query\":\"match_all\",\"limit\":1}";
            try w.interface.print("POST /v1/search HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nConnection: close\r\nContent-Length: {d}\r\n\r\n", .{payload.len});
            try w.interface.flush();
            var rbuf_io: [1024]u8 = undefined;
            var r = conn.reader(io, &rbuf_io);
            var rb100: [64]u8 = undefined;
            var got100: usize = 0;
            while (got100 < 25) {
                const n = try r.interface.readSliceShort(rb100[got100..25]);
                if (n == 0) break;
                got100 += n;
            }
            try std.testing.expect(std.mem.startsWith(u8, rb100[0..got100], "HTTP/1.1 100 Continue\r\n\r\n"));
            try w.interface.writeAll(payload);
            try w.interface.flush();
            var resp_buf: std.ArrayList(u8) = .empty;
            defer resp_buf.deinit(a);
            var rrest: [1024]u8 = undefined;
            while (true) {
                const n = try r.interface.readSliceShort(&rrest);
                if (n == 0) break;
                try resp_buf.appendSlice(a, rrest[0..n]);
            }
            try std.testing.expect(std.mem.startsWith(u8, resp_buf.items, "HTTP/1.1 200 OK"));
        }
    }
    {
        const r405 = try httpRequest(a, io, gaddr, "GET", "/v1/search", "", "");
        defer {
            a.free(r405.headers);
            a.free(r405.body);
        }
        try std.testing.expectEqual(@as(u16, 405), r405.status);
    }
    {
        const r404 = try httpRequest(a, io, gaddr, "GET", "/v1/does-not-exist", "", "");
        defer {
            a.free(r404.headers);
            a.free(r404.body);
        }
        try std.testing.expectEqual(@as(u16, 404), r404.status);
    }

    // 8. Concurrent multi-worker parallel HTTP search verification (4 threads)
    {
        const WorkerCtx = struct {
            io: std.Io,
            addr: std.Io.net.IpAddress,
            ok: bool = false,
            fn run(ctx: *@This()) void {
                const res = httpRequest(std.heap.page_allocator, ctx.io, ctx.addr, "POST", "/v1/search", "", "{\"kinds\":[\"art\"],\"query\":\"match_all\",\"limit\":5}") catch return;
                defer {
                    std.heap.page_allocator.free(res.headers);
                    std.heap.page_allocator.free(res.body);
                }
                ctx.ok = (res.status == 200 and std.mem.indexOf(u8, res.body, "\"count\":35") != null);
            }
        };
        var ctxs: [4]WorkerCtx = undefined;
        var threads: [4]std.Thread = undefined;
        var spawned: usize = 0;
        var joined: usize = 0;
        defer for (joined..spawned) |j| threads[j].join();
        for (0..4) |i| {
            ctxs[i] = .{ .io = io, .addr = gaddr };
            threads[i] = try std.Thread.spawn(.{}, WorkerCtx.run, .{&ctxs[i]});
            spawned = i + 1;
        }
        for (0..spawned) |i| {
            threads[i].join();
            joined = i + 1;
        }
        for (0..spawned) |i| {
            try std.testing.expect(ctxs[i].ok);
        }
    }

    // 9. Adapter Prometheus `/metrics` reports real non-zero HTTP & SDK counters
    {
        const rm = try httpRequest(a, io, gaddr, "GET", "/metrics", "", "");
        defer {
            a.free(rm.headers);
            a.free(rm.body);
        }
        try std.testing.expectEqual(@as(u16, 200), rm.status);
        try std.testing.expect(std.mem.indexOf(u8, rm.body, "burnish_http_ready 1\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, rm.body, "burnish_http_outcome_unknown_total 1\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, rm.body, "burnish_http_route_requests_total{route=\"mutate\"} 10\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, rm.body, "burnish_http_route_requests_total{route=\"bulk\"} 11\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, rm.body, "burnish_http_route_requests_total{route=\"search\"} 9\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, rm.body, "burnish_http_route_requests_total{route=\"page\"} 2\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, rm.body, "burnish_http_sdk_sent_frames_total ") != null);
    }

    // 10. Clean SIGTERM shutdown of `burnish-http` verifies exit code 0 (and 0 DebugAllocator leaks).
    try std.posix.kill(child.id.?, .TERM);
    const term = try child.wait(io);
    child_waited = true;
    try std.testing.expect(term.success());

    // 11. JSON config file mode: valid config starts cleanly, unknown field fails fast.
    {
        const cfg_json = try std.fmt.allocPrint(
            a,
            "{{\"listen\":\"127.0.0.1:0\",\"endpoint_host\":\"127.0.0.1\",\"endpoint_port\":{d},\"server_name\":\"localhost\",\"trust_file\":\"testdata/client-tls/localhost.pem\",\"credential_file\":\"{s}\",\"expected_client\":\"http-adapter\",\"workers\":2}}",
            .{ node.clientAddress().getPort(), cred_path },
        );
        defer a.free(cfg_json);
        try dir.dir.writeFile(io, .{ .sub_path = "gw.json", .data = cfg_json });
        const cfg_path = try dir.dir.realPathFileAlloc(io, "gw.json", a);
        defer a.free(cfg_path);

        var cfg_child = try std.process.spawn(io, .{
            .argv = &.{ "zig-out/bin/burnish-http", cfg_path },
            .stdout = .pipe,
            .stderr = .ignore,
        });
        var cfg_waited = false;
        defer if (!cfg_waited) cfg_child.kill(io);
        var clb: [256]u8 = undefined;
        var cll: usize = 0;
        const cfd = cfg_child.stdout.?.handle;
        while (cll < clb.len) {
            const n = std.c.read(cfd, clb[cll .. cll + 1].ptr, 1);
            if (n < 0) {
                if (std.posix.errno(n) == .INTR) continue;
                break;
            }
            if (n == 0) break;
            cll += 1;
            if (clb[cll - 1] == '\n') break;
        }
        try std.testing.expect(std.mem.startsWith(u8, clb[0..cll], "ready http=127.0.0.1:"));
        try std.posix.kill(cfg_child.id.?, .TERM);
        const cterm = try cfg_child.wait(io);
        cfg_waited = true;
        try std.testing.expect(cterm.success());

        // Unknown field typo in config JSON must fail startup (never silently disable pinning).
        const bad_cfg = try std.fmt.allocPrint(
            a,
            "{{\"listen\":\"127.0.0.1:0\",\"endpoint_host\":\"127.0.0.1\",\"endpoint_port\":{d},\"server_name\":\"localhost\",\"trust_file\":\"testdata/client-tls/localhost.pem\",\"credential\":\"test-secret\",\"expected_domian\":\"00\"}}",
            .{node.clientAddress().getPort()},
        );
        defer a.free(bad_cfg);
        try dir.dir.writeFile(io, .{ .sub_path = "gw_bad.json", .data = bad_cfg });
        const bad_path = try dir.dir.realPathFileAlloc(io, "gw_bad.json", a);
        defer a.free(bad_path);
        var bad_child = try std.process.spawn(io, .{
            .argv = &.{ "zig-out/bin/burnish-http", bad_path },
            .stdout = .ignore,
            .stderr = .ignore,
        });
        const bad_term = try bad_child.wait(io);
        try std.testing.expect(!bad_term.success());
    }
}

test "ClusterNode DX-2 burnish-http preserves outcome_unknown and RequestKey across mid-flight TLS drops (PUT and post-seal bulk)" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const reactors = @import("../../runtime/reactor.zig");
    const tls = @import("../../net/tls.zig");

    const root = try envs.Environment.create(a, io, null);
    defer root.destroy() catch unreachable;
    const driver = try reactors.Reactor.create(root, .{
        .watches = 8,
        .timers = 16,
        .commands = 8,
        .stack_bytes = std.Thread.SpawnConfig.default_stack_size,
    });
    defer {
        driver.stop();
        driver.destroy();
    }
    var server_tls = try tls.Context.server("testdata/client-tls/localhost.pem", "testdata/client-tls/localhost-key.pem", 64 * 1024);
    defer server_tls.deinit();

    const bind_addr = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    var listener = try bind_addr.listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();

    var actx = DropPeerAcceptCtx{
        .io = io,
        .root = root,
        .driver = driver,
        .server_tls = server_tls,
        .listener = &listener,
        .cfg = .{
            .domain = @splat(0x71),
            .nonce = @splat(3),
            .features = wire.negotiation.Features.mutation | wire.negotiation.Features.lookup | wire.negotiation.Features.routes | wire.negotiation.Features.ingestion | wire.negotiation.Features.search,
            .client_name = "gw",
            .enable_ingest = true,
            .bulk_id = .{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff },
            .bulk_chain = @splat(0x42),
        },
    };
    const accept_thread = try std.Thread.spawn(.{}, DropPeerAcceptCtx.run, .{&actx});
    defer {
        actx.stopping.store(true, .release);
        if (std.Io.net.IpAddress.parse("127.0.0.1", port)) |a_wake| {
            if (a_wake.connect(io, .{ .mode = .stream })) |s| s.close(io) else |_| {}
        } else |_| {}
        accept_thread.join();
    }

    const ep_str = try std.fmt.allocPrint(a, "127.0.0.1:{d}", .{port});
    defer a.free(ep_str);
    const argv = [_][]const u8{
        "zig-out/bin/burnish-http",
        "--listen", "127.0.0.1:0",
        "--endpoint", ep_str,
        "--server-name", "localhost",
        "--trust", "testdata/client-tls/localhost.pem",
        "--credential", "secret",
        "--workers", "2",
        "--connections", "1",
        "--active-calls", "4",
        "--input-limit-bytes", "4096",
        "--response-bytes", "4096",
        "--deadline-ms", "5000",
    };
    var child = try std.process.spawn(io, .{ .argv = &argv, .stdout = .pipe, .stderr = .ignore });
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
    const prefix = "ready http=";
    try std.testing.expect(std.mem.startsWith(u8, ready_line, prefix));
    const addr_spec = ready_line[prefix.len..];
    const colon = std.mem.lastIndexOfScalar(u8, addr_spec, ':').?;
    const gaddr = try std.Io.net.IpAddress.parse(addr_spec[0..colon], try std.fmt.parseInt(u16, addr_spec[colon + 1 ..], 10));

    // 1. PUT mutation mid-flight TLS drop -> 502, `outcome_unknown: true`, `X-Request-Key`, `X-Outcome-Unknown`.
    {
        const r = try httpRequest(a, io, gaddr, "PUT", "/v1/entities/art/art-ou", "Idempotency-Key: ou-live-1\r\n", "{\"fields\":{\"title\":\"drop test\"}}");
        defer {
            a.free(r.headers);
            a.free(r.body);
        }
        try std.testing.expectEqual(@as(u16, 502), r.status);
        try std.testing.expect(std.mem.indexOf(u8, r.body, "\"outcome_unknown\":true") != null);
        try std.testing.expect(std.mem.indexOf(u8, r.body, "\"request_key\":\"ou-live-1\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, r.headers, "X-Request-Key: ou-live-1\r\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, r.headers, "X-Outcome-Unknown: true\r\n") != null);
    }

    // 2. POST /v1/bulk Step 4 `get_ingest` drop AFTER durable `seal` (`complete() == false`):
    //    even though `get_ingest.mayChange() == false` in the wire layer, the gateway MUST
    //    preserve `outcome_unknown: true` and `request_key` (ingest session ID).
    {
        const bulk_ou =
            \\{
            \\  "id": "11223344556677889900aabbccddeeff",
            \\  "kinds": ["art"],
            \\  "items": [{"op": "put", "kind": "art", "key": "k-ou", "fields": {"title": "sealed drop"}}]
            \\}
        ;
        const rb = try httpRequest(a, io, gaddr, "POST", "/v1/bulk", "", bulk_ou);
        defer {
            a.free(rb.headers);
            a.free(rb.body);
        }
        try std.testing.expectEqual(@as(u16, 502), rb.status);
        try std.testing.expect(std.mem.indexOf(u8, rb.body, "\"outcome_unknown\":true") != null);
        try std.testing.expect(std.mem.indexOf(u8, rb.body, "\"request_key\":\"11223344556677889900aabbccddeeff\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, rb.headers, "X-Request-Key: 11223344556677889900aabbccddeeff\r\n") != null);
        try std.testing.expect(std.mem.indexOf(u8, rb.headers, "X-Outcome-Unknown: true\r\n") != null);
    }

    const rm = try httpRequest(a, io, gaddr, "GET", "/metrics", "", "");
    defer {
        a.free(rm.headers);
        a.free(rm.body);
    }
    try std.testing.expectEqual(@as(u16, 200), rm.status);
    try std.testing.expect(std.mem.indexOf(u8, rm.body, "burnish_http_outcome_unknown_total 2\n") != null);

    try std.posix.kill(child.id.?, .TERM);
    const term = try child.wait(io);
    child_waited = true;
    try std.testing.expect(term.success());
}

test "ClusterNode DX-3 libburnish_client C11 and Python ctypes live E2E with lease-leak detection" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const builtin = @import("builtin");
    const max_u64 = std.math.maxInt(u64);

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var dir = std.testing.tmpDir(.{});
    defer dir.cleanup();

    var art_schema = model_schema.Schema.init(a);
    defer art_schema.deinit();
    _ = try art_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    _ = try art_schema.addField(.{ .name = "views", .type = .u64, .indexed = true, .stored = true, .fast = true });

    var author_schema = model_schema.Schema.init(a);
    defer author_schema.deinit();
    _ = try author_schema.addField(.{ .name = "name", .type = .text, .indexed = true, .stored = true });
    _ = try author_schema.addField(.{ .name = "rating", .type = .u64, .indexed = true, .stored = true, .fast = true });

    const art_refs = [_]source_schema.Reference{.{ .name = "by_author", .target_kind = "author" }};
    const domain: [16]u8 = @splat(0x5B);
    const creds = [_]gw_config.Credential{.{ .client = "c-sdk", .token_sha256 = testTokenHash(), .management = true }};
    const voters = [_]t.NodeId{1};
    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "art", .range_first = 0, .range_last = max_u64, .voters = &voters, .schema = &art_schema, .references = &art_refs },
        .{ .shard_id = 201, .kind = "author", .range_first = 0, .range_last = max_u64, .voters = &voters, .schema = &author_schema },
    };
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .connections = 8,
        .call_budget = 16,
        .frame_bytes = 64 * 1024,
        .input_bytes = 512 * 1024,
        .response_bytes = 512 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
    };

    const node = try ClusterNode.create(root_env, dir.dir, .{
        .domain = domain,
        .node_id = 1,
        .peer_listen = loopback0,
        .meta_voters = &voters,
        .shards = &shard_specs,
        .credentials = &creds,
        .ingress = ingress_plan,
        .cpu_workers = 2,
        .data_heap_bytes = 32 * 1024 * 1024,
        .control_heap_bytes = 32 * 1024 * 1024,
        .native_heap_bytes = 32 * 1024 * 1024,
        .wal_segment_bytes = 256 * 1024,
        .body_part_bytes = 64 * 1024,
        .checkpoint_wal_bytes = 1024 * 1024,
        .tick_ms = 10,
    });
    defer node.destroy();
    try node.awaitReady(5 * std.time.ns_per_s);

    const abs_lib_dir = try std.Io.Dir.cwd().realPathFileAlloc(io, "zig-out/lib", a);
    defer a.free(abs_lib_dir);
    const lib_name = if (builtin.os.tag == .macos) "libburnish_client.dylib" else "libburnish_client.so";
    const abs_lib_path = try std.fs.path.join(a, &.{ abs_lib_dir, lib_name });
    defer a.free(abs_lib_path);

    var port_buf: [16]u8 = undefined;
    const port_str = try std.fmt.bufPrint(&port_buf, "{d}", .{node.clientAddress().getPort()});

    // 1. Compile and execute C11 harness (`-std=c11 -Wall -Wextra -Werror`) against live ClusterNode.
    const smoke_bin = try compileCClientSmokeTest(a, io, dir.dir, abs_lib_dir);
    defer a.free(smoke_bin);
    try runCheckedCommand(a, io, &.{ smoke_bin, "127.0.0.1", port_str, "testdata/client-tls/localhost.pem", "test-secret" });

    // 2. Execute Python ctypes thin binding E2E + lease-leak guard against the same live ClusterNode.
    try runCheckedCommand(a, io, &.{ "python3", "bindings/python/test_e2e.py", abs_lib_path, "127.0.0.1", port_str, "testdata/client-tls/localhost.pem", "test-secret" });
}

test "ClusterNode DX-3 libburnish_client C11 and Python ctypes live outcome_unknown over mid-flight TLS drop" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const builtin = @import("builtin");
    const tls = @import("../../net/tls.zig");
    const reactors = @import("../../runtime/reactor.zig");

    var dir = std.testing.tmpDir(.{});
    defer dir.cleanup();

    const root = try envs.Environment.create(a, io, null);
    defer root.destroy() catch unreachable;
    const driver = try reactors.Reactor.create(root, .{
        .watches = 8,
        .timers = 16,
        .commands = 8,
        .stack_bytes = std.Thread.SpawnConfig.default_stack_size,
    });
    defer {
        driver.stop();
        driver.destroy();
    }
    var server_tls = try tls.Context.server("testdata/client-tls/localhost.pem", "testdata/client-tls/localhost-key.pem", 64 * 1024);
    defer server_tls.deinit();

    const bind_addr = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    var listener = try bind_addr.listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();

    var actx = DropPeerAcceptCtx{
        .io = io,
        .root = root,
        .driver = driver,
        .server_tls = server_tls,
        .listener = &listener,
        .cfg = .{
            .domain = @splat(0x72),
            .nonce = @splat(4),
            .features = wire.negotiation.Features.mutation | wire.negotiation.Features.lookup | wire.negotiation.Features.routes,
            .client_name = "c-sdk",
            .fail_on_mutate_marker = "ou-server-fail",
        },
    };
    const accept_thread = try std.Thread.spawn(.{}, DropPeerAcceptCtx.run, .{&actx});
    defer {
        actx.stopping.store(true, .release);
        if (std.Io.net.IpAddress.parse("127.0.0.1", port)) |a_wake| {
            if (a_wake.connect(io, .{ .mode = .stream })) |s| s.close(io) else |_| {}
        } else |_| {}
        accept_thread.join();
    }

    const abs_lib_dir = try std.Io.Dir.cwd().realPathFileAlloc(io, "zig-out/lib", a);
    defer a.free(abs_lib_dir);
    const lib_name = if (builtin.os.tag == .macos) "libburnish_client.dylib" else "libburnish_client.so";
    const abs_lib_path = try std.fs.path.join(a, &.{ abs_lib_dir, lib_name });
    defer a.free(abs_lib_path);

    var port_buf: [16]u8 = undefined;
    const port_str = try std.fmt.bufPrint(&port_buf, "{d}", .{port});

    const smoke_bin = try compileCClientSmokeTest(a, io, dir.dir, abs_lib_dir);
    defer a.free(smoke_bin);
    try runCheckedCommand(a, io, &.{ smoke_bin, "--drop-peer", "127.0.0.1", port_str, "testdata/client-tls/localhost.pem", "test-secret" });
    try runCheckedCommand(a, io, &.{ "python3", "bindings/python/test_e2e.py", "--drop-peer", abs_lib_path, "127.0.0.1", port_str, "testdata/client-tls/localhost.pem", "test-secret" });
}

test "ClusterNode DX-4 Playground UI, --cluster-metrics proxy, and Quickstart parent-mutation join scenario E2E" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const max_u64 = std.math.maxInt(u64);

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var dir = std.testing.tmpDir(.{});
    defer dir.cleanup();

    var author_schema = model_schema.Schema.init(a);
    defer author_schema.deinit();
    _ = try author_schema.addField(.{ .name = "name", .type = .text, .indexed = true, .stored = true });
    _ = try author_schema.addField(.{ .name = "rating", .type = .u64, .indexed = true, .stored = true, .fast = true });

    var art_schema = model_schema.Schema.init(a);
    defer art_schema.deinit();
    _ = try art_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    _ = try art_schema.addField(.{ .name = "views", .type = .u64, .indexed = true, .stored = true, .fast = true });

    const art_refs = [_]source_schema.Reference{.{ .name = "by_author", .target_kind = "author" }};
    const domain: [16]u8 = @splat(0x5C);
    const creds = [_]gw_config.Credential{.{ .client = "quickstart-http", .token_sha256 = testTokenHash(), .management = true }};
    const voters = [_]t.NodeId{1};
    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "author", .range_first = 0, .range_last = max_u64, .voters = &voters, .schema = &author_schema },
        .{ .shard_id = 201, .kind = "article", .range_first = 0, .range_last = max_u64, .voters = &voters, .schema = &art_schema, .references = &art_refs },
    };
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .connections = 8,
        .call_budget = 16,
        .frame_bytes = 64 * 1024,
        .input_bytes = 512 * 1024,
        .response_bytes = 512 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
    };

    const node = try ClusterNode.create(root_env, dir.dir, .{
        .domain = domain,
        .node_id = 1,
        .peer_listen = loopback0,
        .meta_voters = &voters,
        .shards = &shard_specs,
        .credentials = &creds,
        .ingress = ingress_plan,
        .cpu_workers = 2,
        .data_heap_bytes = 32 * 1024 * 1024,
        .control_heap_bytes = 32 * 1024 * 1024,
        .native_heap_bytes = 32 * 1024 * 1024,
        .wal_segment_bytes = 256 * 1024,
        .body_part_bytes = 64 * 1024,
        .checkpoint_wal_bytes = 1024 * 1024,
        .tick_ms = 10,
        .metrics_bind = loopback0,
    });
    defer node.destroy();
    try node.awaitReady(5 * std.time.ns_per_s);

    const maddr = node.metricsAddress() orelse return error.MissingMetricsAddress;
    const ep_str = try std.fmt.allocPrint(a, "127.0.0.1:{d}", .{node.clientAddress().getPort()});
    defer a.free(ep_str);
    const m_str = try std.fmt.allocPrint(a, "127.0.0.1:{d}", .{maddr.getPort()});
    defer a.free(m_str);

    // 1. Spawn `burnish-http` with Playground enabled (default) and `--cluster-metrics`.
    {
        var child = try std.process.spawn(io, .{
            .argv = &.{
                "zig-out/bin/burnish-http",
                "--listen", "127.0.0.1:0",
                "--endpoint", ep_str,
                "--server-name", "localhost",
                "--trust", "testdata/client-tls/localhost.pem",
                "--credential", "test-secret",
                "--cluster-metrics", m_str,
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

        // 1a. GET / and GET /playground serve embedded single-HTML Playground with strict security headers.
        for ([_][]const u8{ "/", "/playground" }) |path| {
            const r = try httpRequest(a, io, gaddr, "GET", path, "", "");
            defer {
                a.free(r.headers);
                a.free(r.body);
            }
            try std.testing.expectEqual(@as(u16, 200), r.status);
            try std.testing.expect(std.mem.indexOf(u8, r.headers, "Content-Type: text/html; charset=utf-8\r\n") != null);
            try std.testing.expect(std.mem.indexOf(u8, r.headers, "Content-Security-Policy:") != null);
            try std.testing.expect(std.mem.indexOf(u8, r.headers, "X-Content-Type-Options: nosniff\r\n") != null);
            try std.testing.expect(std.mem.indexOf(u8, r.headers, "X-Frame-Options: DENY\r\n") != null);
            try std.testing.expect(std.mem.indexOf(u8, r.headers, "Referrer-Policy: no-referrer\r\n") != null);
            try std.testing.expect(std.mem.indexOf(u8, r.body, "<title>Burnish Playground</title>") != null);
        }
        {
            const rs = try httpRequest(a, io, gaddr, "GET", "/v1/status", "", "");
            defer {
                a.free(rs.headers);
                a.free(rs.body);
            }
            try std.testing.expectEqual(@as(u16, 200), rs.status);
            try std.testing.expect(std.mem.indexOf(u8, rs.body, "\"call_capacity\":8") != null);
        }
        {
            const rh = try httpRequest(a, io, gaddr, "HEAD", "/", "", "");
            defer {
                a.free(rh.headers);
                a.free(rh.body);
            }
            try std.testing.expectEqual(@as(u16, 200), rh.status);
            try std.testing.expectEqual(@as(usize, 0), rh.body.len);
        }
        {
            const rp = try httpRequest(a, io, gaddr, "POST", "/", "", "{}");
            defer {
                a.free(rp.headers);
                a.free(rp.body);
            }
            try std.testing.expectEqual(@as(u16, 405), rp.status);
            try std.testing.expect(std.mem.indexOf(u8, rp.headers, "Allow: GET, HEAD\r\n") != null);
        }

        // 1b. Quickstart scenario: seed sample authors + articles -> join(rating>=99) == 0 -> PATCH parent author -> join == 2!
        const seed_bulk =
            \\{
            \\  "kinds": ["author", "article"],
            \\  "items": [
            \\    {"op": "put", "kind": "author", "key": "ada", "fields": {"name": "Ada Lovelace", "rating": 98}},
            \\    {"op": "put", "kind": "author", "key": "grace", "fields": {"name": "Grace Hopper", "rating": 95}},
            \\    {"op": "put", "kind": "article", "key": "art-1", "fields": {"title": "zig distributed search engine", "views": 500}, "references": {"by_author": [{"kind": "author", "key": "ada"}]}},
            \\    {"op": "put", "kind": "article", "key": "art-2", "fields": {"title": "zig multi hop join architecture", "views": 350}, "references": {"by_author": [{"kind": "author", "key": "ada"}]}},
            \\    {"op": "put", "kind": "article", "key": "art-3", "fields": {"title": "zig hybrid ann candidate window", "views": 200}, "references": {"by_author": [{"kind": "author", "key": "grace"}]}}
            \\  ]
            \\}
        ;
        {
            const rb = try httpRequest(a, io, gaddr, "POST", "/v1/bulk", "", seed_bulk);
            defer {
                a.free(rb.headers);
                a.free(rb.body);
            }
            try std.testing.expectEqual(@as(u16, 200), rb.status);
            try std.testing.expect(std.mem.indexOf(u8, rb.body, "\"complete\":true") != null);
        }

        const join_dsl =
            \\{
            \\  "kinds": ["article"],
            \\  "query": {
            \\    "and": [
            \\      {"term": {"field": "title", "value": "zig"}},
            \\      {"relation": {"field": "by_author", "direction": "outgoing", "targets": ["author"], "where": {"range": {"field": "rating", "gte": 99, "lte": 1000}}}}
            \\    ]
            \\  },
            \\  "mode": "fresh",
            \\  "limit": 10
            \\}
        ;
        {
            const rs0 = try httpRequest(a, io, gaddr, "POST", "/v1/search", "", join_dsl);
            defer {
                a.free(rs0.headers);
                a.free(rs0.body);
            }
            try std.testing.expectEqual(@as(u16, 200), rs0.status);
            try std.testing.expect(std.mem.indexOf(u8, rs0.body, "\"count\":0") != null);
        }

        // Mutate parent author `ada` (rating 98 -> 100): no child re-index required!
        {
            const rp = try httpRequest(a, io, gaddr, "PATCH", "/v1/entities/author/ada", "Idempotency-Key: qs-patch-ada\r\n", "{\"fields\":{\"rating\":100}}");
            defer {
                a.free(rp.headers);
                a.free(rp.body);
            }
            try std.testing.expectEqual(@as(u16, 200), rp.status);
            try std.testing.expect(std.mem.indexOf(u8, rp.body, "\"status\":\"applied\"") != null);
        }

        // Re-run exact same distributed join -> immediately returns both of Ada's articles!
        {
            const rs1 = try httpRequest(a, io, gaddr, "POST", "/v1/search", "", join_dsl);
            defer {
                a.free(rs1.headers);
                a.free(rs1.body);
            }
            try std.testing.expectEqual(@as(u16, 200), rs1.status);
            try std.testing.expect(std.mem.indexOf(u8, rs1.body, "\"count\":2") != null);
            try std.testing.expect(std.mem.indexOf(u8, rs1.body, "\"art-1\"") != null);
            try std.testing.expect(std.mem.indexOf(u8, rs1.body, "\"art-2\"") != null);
        }

        // 1c. GET/HEAD/POST /v1/cluster/metrics proxies live ClusterNode Shard / Raft / Memory Budget metrics!
        {
            const rm = try httpRequest(a, io, gaddr, "GET", "/v1/cluster/metrics", "", "");
            defer {
                a.free(rm.headers);
                a.free(rm.body);
            }
            try std.testing.expectEqual(@as(u16, 200), rm.status);
            try std.testing.expect(std.mem.indexOf(u8, rm.headers, "Content-Type: text/plain; version=0.0.4; charset=utf-8\r\n") != null);
            try std.testing.expect(std.mem.indexOf(u8, rm.headers, "X-Content-Type-Options: nosniff\r\n") != null);
            try std.testing.expect(std.mem.indexOf(u8, rm.body, "burnish_total_live_docs 5\n") != null);
            try std.testing.expect(std.mem.indexOf(u8, rm.body, "burnish_shard_is_leader{shard=\"101\",kind=\"author\"} 1\n") != null);
            try std.testing.expect(std.mem.indexOf(u8, rm.body, "burnish_shard_is_leader{shard=\"201\",kind=\"article\"} 1\n") != null);
            try std.testing.expect(std.mem.indexOf(u8, rm.body, "burnish_heap_limit_bytes{pool=\"data\"} 33554432\n") != null);
        }
        {
            const rmh = try httpRequest(a, io, gaddr, "HEAD", "/v1/cluster/metrics", "", "");
            defer {
                a.free(rmh.headers);
                a.free(rmh.body);
            }
            try std.testing.expectEqual(@as(u16, 200), rmh.status);
            try std.testing.expectEqual(@as(usize, 0), rmh.body.len);
        }
        {
            const rmp = try httpRequest(a, io, gaddr, "POST", "/v1/cluster/metrics", "", "");
            defer {
                a.free(rmp.headers);
                a.free(rmp.body);
            }
            try std.testing.expectEqual(@as(u16, 405), rmp.status);
            try std.testing.expect(std.mem.indexOf(u8, rmp.headers, "Allow: GET, HEAD\r\n") != null);
        }

        try std.posix.kill(child.id.?, .TERM);
        const term = try child.wait(io);
        child_waited = true;
        try std.testing.expect(term.success());
    }

    // 2. Spawn `burnish-http --no-playground` without `--cluster-metrics`: both endpoints return 404.
    {
        var child = try std.process.spawn(io, .{
            .argv = &.{
                "zig-out/bin/burnish-http",
                "--listen", "127.0.0.1:0",
                "--endpoint", ep_str,
                "--server-name", "localhost",
                "--trust", "testdata/client-tls/localhost.pem",
                "--credential", "test-secret",
                "--no-playground",
                "--workers", "1",
                "--connections", "1",
                "--active-calls", "4",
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

        const r_root = try httpRequest(a, io, gaddr, "GET", "/", "", "");
        defer {
            a.free(r_root.headers);
            a.free(r_root.body);
        }
        try std.testing.expectEqual(@as(u16, 404), r_root.status);

        const r_pg = try httpRequest(a, io, gaddr, "GET", "/playground", "", "");
        defer {
            a.free(r_pg.headers);
            a.free(r_pg.body);
        }
        try std.testing.expectEqual(@as(u16, 404), r_pg.status);

        const r_cm = try httpRequest(a, io, gaddr, "GET", "/v1/cluster/metrics", "", "");
        defer {
            a.free(r_cm.headers);
            a.free(r_cm.body);
        }
        try std.testing.expectEqual(@as(u16, 404), r_cm.status);
        try std.testing.expect(std.mem.indexOf(u8, r_cm.body, "cluster_metrics_not_configured") != null);

        try std.posix.kill(child.id.?, .TERM);
        const term = try child.wait(io);
        child_waited = true;
        try std.testing.expect(term.success());
    }

    // 3. ConfigFile JSON with `enable_playground: false` and unreachable `cluster_metrics` -> 404 on /playground and 502 on /v1/cluster/metrics.
    {
        var closed_listener = try loopback0.listen(io, .{ .reuse_address = true });
        const closed_port = closed_listener.socket.address.getPort();
        closed_listener.deinit(io);

        const cfg_json = try std.fmt.allocPrint(a,
            \\{{
            \\  "listen": "127.0.0.1:0",
            \\  "endpoint_host": "127.0.0.1",
            \\  "endpoint_port": {d},
            \\  "server_name": "localhost",
            \\  "trust_file": "testdata/client-tls/localhost.pem",
            \\  "credential": "test-secret",
            \\  "workers": 1,
            \\  "connections": 1,
            \\  "active_calls": 4,
            \\  "enable_playground": false,
            \\  "cluster_metrics": "127.0.0.1:{d}"
            \\}}
        , .{ node.clientAddress().getPort(), closed_port });
        defer a.free(cfg_json);
        try dir.dir.writeFile(io, .{ .sub_path = "gw_dx4.json", .data = cfg_json });
        const cfg_path = try dir.dir.realPathFileAlloc(io, "gw_dx4.json", a);
        defer a.free(cfg_path);

        var child = try std.process.spawn(io, .{
            .argv = &.{ "zig-out/bin/burnish-http", cfg_path },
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

        const r_pg = try httpRequest(a, io, gaddr, "GET", "/playground", "", "");
        defer {
            a.free(r_pg.headers);
            a.free(r_pg.body);
        }
        try std.testing.expectEqual(@as(u16, 404), r_pg.status);

        const r_cm = try httpRequest(a, io, gaddr, "GET", "/v1/cluster/metrics", "", "");
        defer {
            a.free(r_cm.headers);
            a.free(r_cm.body);
        }
        try std.testing.expectEqual(@as(u16, 502), r_cm.status);
        try std.testing.expect(std.mem.indexOf(u8, r_cm.body, "cluster_metrics_unavailable") != null);

        try std.posix.kill(child.id.?, .TERM);
        const term = try child.wait(io);
        child_waited = true;
        try std.testing.expect(term.success());
    }
}

test "Q-EXT live 2-shard ClusterNode + burnish-http E2E: math/decay/if scoring, collapse, suggest, histogram/date_histogram/cardinality, and window paging" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;
    var dir = std.testing.tmpDir(.{});
    defer dir.cleanup();

    var prod_schema = model_schema.Schema.init(a);
    defer prod_schema.deinit();
    _ = try prod_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    _ = try prod_schema.addField(.{ .name = "brand", .type = .string, .indexed = true, .stored = true, .fast = true });
    _ = try prod_schema.addField(.{ .name = "views", .type = .u64, .indexed = true, .stored = true, .fast = true });
    _ = try prod_schema.addField(.{ .name = "price", .type = .f64, .indexed = true, .stored = true, .fast = true });
    _ = try prod_schema.addField(.{ .name = "ts", .type = .date, .indexed = true, .stored = true, .fast = true });

    const domain: [16]u8 = @splat(0x7E);
    const creds = [_]gw_config.Credential{.{ .client = "qext-http", .token_sha256 = testTokenHash(), .management = true }};
    const voters = [_]t.NodeId{1};
    const mid: u64 = std.math.maxInt(u64) / 2;
    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "product", .range_first = 0, .range_last = mid, .voters = &voters, .schema = &prod_schema },
        .{ .shard_id = 102, .kind = "product", .range_first = mid + 1, .range_last = std.math.maxInt(u64), .voters = &voters, .schema = &prod_schema },
    };
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .connections = 8,
        .call_budget = 16,
        .frame_bytes = 64 * 1024,
        .input_bytes = 512 * 1024,
        .response_bytes = 512 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
    };

    const node = try ClusterNode.create(root_env, dir.dir, .{
        .domain = domain,
        .node_id = 1,
        .peer_listen = loopback0,
        .meta_voters = &voters,
        .shards = &shard_specs,
        .credentials = &creds,
        .ingress = ingress_plan,
        .cpu_workers = 2,
        .data_heap_bytes = 32 * 1024 * 1024,
        .control_heap_bytes = 32 * 1024 * 1024,
        .native_heap_bytes = 32 * 1024 * 1024,
        .wal_segment_bytes = 256 * 1024,
        .body_part_bytes = 64 * 1024,
        .checkpoint_wal_bytes = 1024 * 1024,
        .tick_ms = 10,
    });
    defer node.destroy();
    try node.awaitReady(5 * std.time.ns_per_s);

    const ep_str = try std.fmt.allocPrint(a, "127.0.0.1:{d}", .{node.clientAddress().getPort()});
    defer a.free(ep_str);

    var child = try std.process.spawn(io, .{
        .argv = &.{
            "zig-out/bin/burnish-http",
            "--listen", "127.0.0.1:0",
            "--endpoint", ep_str,
            "--server-name", "localhost",
            "--trust", "testdata/client-tls/localhost.pem",
            "--credential", "test-secret",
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

    // Seed 6 products across both shards (with overlapping brand "acme" + "beta" + "gamma")
    const seeds = [_]struct { key: []const u8, body: []const u8 }{
        .{ .key = "item-1", .body = "{\"fields\":{\"title\":\"laptop pro\",\"brand\":\"acme\",\"views\":100,\"price\":15.0,\"ts\":\"2024-01-01T00:00:00Z\"}}" },
        .{ .key = "item-2", .body = "{\"fields\":{\"title\":\"laptop ultra\",\"brand\":\"acme\",\"views\":1000,\"price\":18.0,\"ts\":\"2024-01-01T01:00:00Z\"}}" },
        .{ .key = "item-3", .body = "{\"fields\":{\"title\":\"laptop air\",\"brand\":\"acme\",\"views\":0,\"price\":25.0,\"ts\":\"2024-01-01T01:30:00Z\"}}" },
        .{ .key = "item-4", .body = "{\"fields\":{\"title\":\"lantern camp\",\"brand\":\"beta\",\"views\":200,\"price\":29.0,\"ts\":\"2024-01-01T02:00:00Z\"}}" },
        .{ .key = "item-5", .body = "{\"fields\":{\"title\":\"lamp desk\",\"brand\":\"gamma\",\"views\":50,\"price\":12.0,\"ts\":\"2024-01-01T00:15:00Z\"}}" },
        .{ .key = "item-del", .body = "{\"fields\":{\"title\":\"lazergun ghost\",\"brand\":\"deleted\",\"views\":5000,\"price\":99.0,\"ts\":\"2024-01-01T02:00:00Z\"}}" },
    };
    for (seeds) |sd| {
        const path = try std.fmt.allocPrint(a, "/v1/entities/product/{s}", .{sd.key});
        defer a.free(path);
        const hdr = try std.fmt.allocPrint(a, "Idempotency-Key: put-{s}\r\n", .{sd.key});
        defer a.free(hdr);
        const r = try httpRequest(a, io, gaddr, "PUT", path, hdr, sd.body);
        defer {
            a.free(r.headers);
            a.free(r.body);
        }
        try std.testing.expectEqual(@as(u16, 200), r.status);
    }
    // Delete item-del so "lazergun" must NEVER appear in live suggests
    {
        const rd = try httpRequest(a, io, gaddr, "DELETE", "/v1/entities/product/item-del", "Idempotency-Key: del-item-del\r\n", "");
        defer {
            a.free(rd.headers);
            a.free(rd.body);
        }
        try std.testing.expectEqual(@as(u16, 200), rd.status);
    }

    // 1. Exhaustive Q-EXT search over HTTP JSON DSL
    const qext_dsl =
        \\{
        \\  "kinds": ["product"],
        \\  "query": "match_all",
        \\  "mode": "fresh",
        \\  "limit": 10,
        \\  "score": {
        \\    "add": [
        \\      {
        \\        "if": {
        \\          "when": {"op": "gt", "left": {"field": "views"}, "right": 0},
        \\          "then": {"clamp": {"of": {"ln": {"field": "views"}}, "min": 0.0, "max": 20.0}},
        \\          "else": 0.0
        \\        }
        \\      },
        \\      {"decay": {"curve": "gauss", "of": {"field": "price"}, "origin": 18.0, "scale": 10.0, "offset": 0.0, "decay": 0.5}}
        \\    ]
        \\  },
        \\  "aggs": {
        \\    "price_hist": {"histogram": {"field": "price", "interval": 10.0}},
        \\    "ts_hist": {"date_histogram": {"field": "ts", "interval": 3600000000}},
        \\    "unique_brands": {"cardinality": {"field": "brand", "precision": 12}}
        \\  },
        \\  "collapse": {"by": {"field": "brand"}, "inner_hits": 2},
        \\  "suggest": {
        \\    "auto": {"field": "title", "text": "la", "mode": "prefix", "size": 5}
        \\  }
        \\}
    ;
    {
        const rs = try httpRequest(a, io, gaddr, "POST", "/v1/search", "", qext_dsl);
        defer {
            a.free(rs.headers);
            a.free(rs.body);
        }
        try std.testing.expectEqual(@as(u16, 200), rs.status);
        try std.testing.expect(std.mem.indexOf(u8, rs.body, "\"count\":5") != null);
        // acme has 3 docs collapsed to inner_hits=2 (item-2, item-1; item-3 dropped!)
        try std.testing.expect(std.mem.indexOf(u8, rs.body, "\"key\":\"item-2\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, rs.body, "\"key\":\"item-1\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, rs.body, "\"key\":\"item-3\"") == null);
        try std.testing.expect(std.mem.indexOf(u8, rs.body, "\"collapse_key\":\"acme\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, rs.body, "\"value\":3,\"approximate\":true") != null);
        try std.testing.expect(std.mem.indexOf(u8, rs.body, "\"text\":\"laptop\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, rs.body, "\"doc_freq\":3") != null);
        try std.testing.expect(std.mem.indexOf(u8, rs.body, "lazergun") == null);
    }

    // 2. Candidate-window + Collapse + Suggest + Cardinality + Frozen Paging (`page` -> `next_page`)!
    const win_dsl =
        \\{
        \\  "kinds": ["product"],
        \\  "query": "match_all",
        \\  "mode": "fresh",
        \\  "limit": 2,
        \\  "page": {"lifetime_ms": 15000},
        \\  "retrieve": {
        \\    "branches": [
        \\      {"lexical": "match_all", "size": 10, "weight": 1.0}
        \\    ],
        \\    "fuse": {"rrf": 60.0},
        \\    "size": 10
        \\  },
        \\  "sort": [{"by": {"field": "views"}, "order": "desc"}],
        \\  "aggs": {
        \\    "unique_brands": {"cardinality": {"field": "brand", "precision": 12}}
        \\  },
        \\  "collapse": {"by": {"field": "brand"}, "inner_hits": 1},
        \\  "suggest": {
        \\    "auto": {"field": "title", "text": "lap", "mode": "prefix", "size": 5}
        \\  }
        \\}
    ;
    {
        const rw1 = try httpRequest(a, io, gaddr, "POST", "/v1/search", "", win_dsl);
        defer {
            a.free(rw1.headers);
            a.free(rw1.body);
        }
        try std.testing.expectEqual(@as(u16, 200), rw1.status);
        try std.testing.expect(std.mem.indexOf(u8, rw1.body, "\"collapse_key\":\"acme\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, rw1.body, "\"collapse_key\":\"beta\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, rw1.body, "\"value\":3,\"approximate\":true") != null);
        try std.testing.expect(std.mem.indexOf(u8, rw1.body, "\"text\":\"laptop\"") != null);

        // Extract cursor token and request Page 2 (should return 3rd group: gamma / item-5)
        const c_marker = "\"cursor\":\"";
        const c_pos = std.mem.indexOf(u8, rw1.body, c_marker) orelse return error.MissingPageCursor;
        const tok = rw1.body[c_pos + c_marker.len .. c_pos + c_marker.len + 64];
        const p2_body = try std.fmt.allocPrint(a, "{{\"cursor\":\"{s}\",\"sequence\":2,\"size\":2}}", .{tok});
        defer a.free(p2_body);
        const rw2 = try httpRequest(a, io, gaddr, "POST", "/v1/pages/next", "", p2_body);
        defer {
            a.free(rw2.headers);
            a.free(rw2.body);
        }
        try std.testing.expectEqual(@as(u16, 200), rw2.status);
        try std.testing.expect(std.mem.indexOf(u8, rw2.body, "\"key\":\"item-5\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, rw2.body, "\"collapse_key\":\"gamma\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, rw2.body, "\"value\":3,\"approximate\":true") != null);
        try std.testing.expect(std.mem.indexOf(u8, rw2.body, "\"text\":\"laptop\"") != null);
    }

    // 3. Group-boundary pagination (`limit=1, inner_hits=2`) across BOTH exhaustive AND frozen-window cursors:
    //    Page 1 MUST return the full "acme" group (item-2 + item-1 = 2 hits) without splitting the group;
    //    Page 2 MUST start cleanly at "beta" (item-4), Page 3 at "gamma" (item-5), Page 4 empty!
    const paging_cases = [_][]const u8{
        // Exhaustive collapsed paging
        \\{
        \\  "kinds": ["product"],
        \\  "query": "match_all",
        \\  "mode": "fresh",
        \\  "limit": 1,
        \\  "page": {"lifetime_ms": 15000},
        \\  "sort": [{"by": {"field": "views"}, "order": "desc"}],
        \\  "collapse": {"by": {"field": "brand"}, "inner_hits": 2}
        \\}
        ,
        // Frozen candidate-window collapsed paging
        \\{
        \\  "kinds": ["product"],
        \\  "query": "match_all",
        \\  "mode": "fresh",
        \\  "limit": 1,
        \\  "page": {"lifetime_ms": 15000},
        \\  "retrieve": {
        \\    "branches": [{"lexical": "match_all", "size": 10, "weight": 1.0}],
        \\    "fuse": {"rrf": 60.0},
        \\    "size": 10
        \\  },
        \\  "sort": [{"by": {"field": "views"}, "order": "desc"}],
        \\  "collapse": {"by": {"field": "brand"}, "inner_hits": 2}
        \\}
        ,
    };
    for (paging_cases) |body_dsl| {
        const p1 = try httpRequest(a, io, gaddr, "POST", "/v1/search", "", body_dsl);
        defer {
            a.free(p1.headers);
            a.free(p1.body);
        }
        try std.testing.expectEqual(@as(u16, 200), p1.status);
        try std.testing.expect(std.mem.indexOf(u8, p1.body, "\"key\":\"item-2\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, p1.body, "\"key\":\"item-1\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, p1.body, "\"key\":\"item-4\"") == null);

        const c_marker = "\"cursor\":\"";
        const c_pos = std.mem.indexOf(u8, p1.body, c_marker) orelse return error.MissingPageCursor;
        const tok = p1.body[c_pos + c_marker.len .. c_pos + c_marker.len + 64];

        const p2_req = try std.fmt.allocPrint(a, "{{\"cursor\":\"{s}\",\"sequence\":2,\"size\":1}}", .{tok});
        defer a.free(p2_req);
        const p2 = try httpRequest(a, io, gaddr, "POST", "/v1/pages/next", "", p2_req);
        defer {
            a.free(p2.headers);
            a.free(p2.body);
        }
        try std.testing.expectEqual(@as(u16, 200), p2.status);
        try std.testing.expect(std.mem.indexOf(u8, p2.body, "\"key\":\"item-4\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, p2.body, "\"collapse_key\":\"beta\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, p2.body, "\"key\":\"item-1\"") == null);
        try std.testing.expect(std.mem.indexOf(u8, p2.body, "\"key\":\"item-5\"") == null);

        const p3_req = try std.fmt.allocPrint(a, "{{\"cursor\":\"{s}\",\"sequence\":3,\"size\":1}}", .{tok});
        defer a.free(p3_req);
        const p3 = try httpRequest(a, io, gaddr, "POST", "/v1/pages/next", "", p3_req);
        defer {
            a.free(p3.headers);
            a.free(p3.body);
        }
        try std.testing.expectEqual(@as(u16, 200), p3.status);
        try std.testing.expect(std.mem.indexOf(u8, p3.body, "\"key\":\"item-5\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, p3.body, "\"collapse_key\":\"gamma\"") != null);

        const p4_req = try std.fmt.allocPrint(a, "{{\"cursor\":\"{s}\",\"sequence\":4,\"size\":1}}", .{tok});
        defer a.free(p4_req);
        const p4 = try httpRequest(a, io, gaddr, "POST", "/v1/pages/next", "", p4_req);
        defer {
            a.free(p4.headers);
            a.free(p4.body);
        }
        try std.testing.expectEqual(@as(u16, 200), p4.status);
        try std.testing.expect(std.mem.indexOf(u8, p4.body, "\"hits\":[]") != null);
    }

    try std.posix.kill(child.id.?, .TERM);
    const term = try child.wait(io);
    child_waited = true;
    try std.testing.expect(term.success());
}

test "ZS-327 live 2-node 4-shard keyset pagination matches exhaustive single-shot parity across score, field/null sort, multi-kind, aggregates, hydration, and collapse" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const sdk = @import("../../client.zig");

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;

    var alpha_schema = model_schema.Schema.init(a);
    defer alpha_schema.deinit();
    _ = try alpha_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    _ = try alpha_schema.addField(.{ .name = "price", .type = .i64, .indexed = true, .stored = true, .fast = true });
    _ = try alpha_schema.addField(.{ .name = "cat", .type = .string, .indexed = true, .stored = true, .fast = true });
    _ = try alpha_schema.addField(.{ .name = "pos", .type = .point, .dimensions = 2, .indexed = true, .stored = true, .fast = true });
    const alpha_refs = [_]source_schema.Reference{
        .{ .name = "in_beta", .target_kind = "beta" },
    };

    var beta_schema = model_schema.Schema.init(a);
    defer beta_schema.deinit();
    _ = try beta_schema.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    _ = try beta_schema.addField(.{ .name = "price", .type = .i64, .indexed = true, .stored = true, .fast = true });

    const domain = [16]u8{ 0x32, 0x37, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01 };
    const meta_voters = [_]t.NodeId{1};
    const n1_only = [_]t.NodeId{1};
    const n2_only = [_]t.NodeId{2};
    const mid: u64 = std.math.maxInt(u64) / 2;

    const shard_specs = [_]ShardSpec{
        .{ .shard_id = 101, .kind = "alpha", .range_first = 0, .range_last = mid, .voters = &n1_only, .schema = &alpha_schema, .references = &alpha_refs },
        .{ .shard_id = 102, .kind = "alpha", .range_first = mid + 1, .range_last = std.math.maxInt(u64), .voters = &n2_only, .schema = &alpha_schema, .references = &alpha_refs },
        .{ .shard_id = 201, .kind = "beta", .range_first = 0, .range_last = mid, .voters = &n1_only, .schema = &beta_schema },
        .{ .shard_id = 202, .kind = "beta", .range_first = mid + 1, .range_last = std.math.maxInt(u64), .voters = &n2_only, .schema = &beta_schema },
    };

    const creds = [_]gw_config.Credential{.{ .client = "c327", .token_sha256 = testTokenHash(), .management = true }};
    const loopback0 = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const ingress_plan = ingress_mod.Plan{
        .listen = loopback0,
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .connections = 8,
        .call_budget = 16,
        .frame_bytes = 64 * 1024,
        .input_bytes = 512 * 1024,
        .response_bytes = 1024 * 1024,
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 2 * std.time.ns_per_s,
        .certificate_bytes = 64 * 1024,
    };

    var dirs: [2]std.testing.TmpDir = .{ std.testing.tmpDir(.{}), std.testing.tmpDir(.{}) };
    defer for (&dirs) |*d| d.cleanup();
    var nodes: [2]?*ClusterNode = .{ null, null };
    defer for (nodes) |maybe| if (maybe) |n| n.destroy();

    for (0..2) |i| {
        nodes[i] = try ClusterNode.create(root_env, dirs[i].dir, .{
            .domain = domain,
            .node_id = i + 1,
            .peer_listen = loopback0,
            .meta_voters = &meta_voters,
            .shards = &shard_specs,
            .credentials = &creds,
            .ingress = ingress_plan,
            .cpu_workers = 2,
            .data_heap_bytes = 64 * 1024 * 1024,
            .control_heap_bytes = 64 * 1024 * 1024,
            .native_heap_bytes = 64 * 1024 * 1024,
            .wal_segment_bytes = 64 * 1024,
            .body_part_bytes = 64 * 1024,
            .checkpoint_wal_bytes = 512 * 1024,
            .tick_ms = 10,
        });
    }
    try nodes[0].?.addPeer(2, nodes[1].?.peerAddress());
    try nodes[1].?.addPeer(1, nodes[0].?.peerAddress());
    for (nodes) |n| try n.?.awaitReady(15 * std.time.ns_per_s);

    const client = try sdk.Client.create(a, io, .{
        .endpoint = .{ .host = "127.0.0.1", .port = nodes[0].?.clientAddress().getPort(), .server_name = "localhost" },
        .trust = .{ .file = "testdata/client-tls/localhost.pem" },
        .credential = "test-secret",
        .expected_domain = domain,
        .expected_client = "c327",
        .heap_bytes = 8 << 20,
        .active_calls = 4,
        .frame_bytes = ingress_plan.frame_bytes,
        .worker_count = 1,
        .stack_bytes = try sdk.Client.stackBytes(1),
        .handshake_ns = 5 * std.time.ns_per_s,
        .drain_ns = 5 * std.time.ns_per_s,
        .certificate_bytes = ingress_plan.certificate_bytes,
    });
    defer {
        client.close();
        client.join() catch {};
        client.destroy() catch {};
    }
    try client.awaitReady();

    // Seed 72 `alpha` docs (varied BM25 score + ties + null prices + 6 collapse categories)
    // and 36 `beta` docs distributed across both Node 1 (local) and Node 2 (remote RPC).
    const cats = [_][]const u8{ "c0", "c1", "c2", "c3", "c4", "c5" };
    for (0..72) |i| {
        var kbuf: [24]u8 = undefined;
        var rbuf: [24]u8 = undefined;
        var jbuf: [256]u8 = undefined;
        const key = std.fmt.bufPrint(&kbuf, "a-{d:0>3}", .{i}) catch unreachable;
        const req_id = std.fmt.bufPrint(&rbuf, "put-a-{d}", .{i}) catch unreachable;
        const title = switch (i % 4) {
            0 => "burnish keyset pagination",
            1 => "burnish burnish keyset",
            2 => "burnish keyset",
            else => "burnish engine keyset doc",
        };
        const body = if (i % 9 == 0)
            std.fmt.bufPrint(&jbuf, "{{\"fields\":{{\"title\":\"{s}\",\"cat\":\"{s}\",\"pos\":[{d}.0,{d}.0]}},\"references\":{{\"in_beta\":[{{\"kind\":\"beta\",\"key\":\"b-{d:0>3}\"}}]}}}}", .{ title, cats[i % cats.len], i, i * 2, i % 36 }) catch unreachable
        else
            std.fmt.bufPrint(&jbuf, "{{\"fields\":{{\"title\":\"{s}\",\"price\":{d},\"cat\":\"{s}\",\"pos\":[{d}.0,{d}.0]}},\"references\":{{\"in_beta\":[{{\"kind\":\"beta\",\"key\":\"b-{d:0>3}\"}}]}}}}", .{ title, @as(i64, @intCast((i % 12) * 10)), cats[i % cats.len], i, i * 2, i % 36 }) catch unreachable;
        const r = try client.mutateJsonSync(
            .{ .domain = domain, .operation = .put, .key = .{ .kind = "alpha", .key = key } },
            req_id,
            body,
            null,
        );
        defer r.release();
        try std.testing.expect(r.value() == .mutation and r.value().mutation == .applied);
    }
    for (0..36) |i| {
        var kbuf: [24]u8 = undefined;
        var rbuf: [24]u8 = undefined;
        var jbuf: [256]u8 = undefined;
        const key = std.fmt.bufPrint(&kbuf, "b-{d:0>3}", .{i}) catch unreachable;
        const req_id = std.fmt.bufPrint(&rbuf, "put-b-{d}", .{i}) catch unreachable;
        const title = if (i % 2 == 0) "burnish keyset" else "burnish burnish keyset";
        const body = std.fmt.bufPrint(&jbuf, "{{\"fields\":{{\"title\":\"{s}\",\"price\":{d}}}}}", .{ title, @as(i64, @intCast((i % 10) * 10)) }) catch unreachable;
        const r = try client.mutateJsonSync(
            .{ .domain = domain, .operation = .put, .key = .{ .kind = "beta", .key = key } },
            req_id,
            body,
            null,
        );
        defer r.release();
        try std.testing.expect(r.value() == .mutation and r.value().mutation == .applied);
    }

    const HitSnap = struct {
        kind: []u8,
        key: []u8,
        score: f32,
        source_present: bool,
        fn deinit(self: @This(), alloc: A) void {
            alloc.free(self.kind);
            alloc.free(self.key);
        }
    };

    // 1. Default BM25 score sort across 2 shards (local + remote RPC) with variable page sizes (7, 11, 5, 13...) + replay + trailing empty page.
    {
        var sb = sdk.SearchBuilder.init(a);
        defer sb.deinit();
        try sb.addKind("alpha");
        {
            var qb = sdk.QueryBuilder.init(a);
            defer qb.deinit();
            const t1 = try qb.term("title", "burnish");
            try sb.setQueryPlan(try qb.build(t1));
        }
        sb.setMode(.fresh);
        sb.setLimit(200);
        const full = try client.searchSync(try sb.build(), null);
        defer full.release();
        try std.testing.expect(full.value() == .search);
        try std.testing.expectEqual(@as(u64, 72), full.value().search.count);
        try std.testing.expectEqual(@as(usize, 72), full.value().search.hits.len);

        // Now sweep all 72 hits via cursor with varying page sizes!
        sb.setLimit(7);
        sb.setPage(30 * std.time.ns_per_s);
        const p1 = try client.searchSync(try sb.build(), null);
        defer p1.release();
        try std.testing.expect(p1.value() == .search);
        const cur = try a.dupe(u8, p1.value().search.page.?.cursor);
        defer a.free(cur);

        var collected: std.ArrayList(HitSnap) = .empty;
        defer {
            for (collected.items) |h| h.deinit(a);
            collected.deinit(a);
        }
        for (p1.value().search.hits) |h| {
            try collected.append(a, .{ .kind = try a.dupe(u8, h.kind), .key = try a.dupe(u8, h.key), .score = h.score, .source_present = h.source_json != null });
        }

        const sizes = [_]u64{ 11, 5, 13, 9, 10, 12, 10 };
        var seq: u64 = 2;
        for (sizes) |sz| {
            const np = try client.nextPageSync(.{ .cursor = cur, .sequence = seq, .size = sz }, null);
            defer np.release();
            try std.testing.expect(np.value() == .search);
            try std.testing.expectEqual(@as(u64, 72), np.value().search.count);
            for (np.value().search.hits) |h| {
                try collected.append(a, .{ .kind = try a.dupe(u8, h.kind), .key = try a.dupe(u8, h.key), .score = h.score, .source_present = h.source_json != null });
            }
            // Verify idempotent replay on seq=2
            if (seq == 2) {
                const rep = try client.nextPageSync(.{ .cursor = cur, .sequence = 2, .size = sz }, null);
                defer rep.release();
                try std.testing.expect(rep.value() == .search);
                try std.testing.expectEqual(np.value().search.hits.len, rep.value().search.hits.len);
                try std.testing.expectEqualStrings(np.value().search.hits[0].key, rep.value().search.hits[0].key);
            }
            seq += 1;
        }
        // Trailing empty page after all 72 hits
        const empty_p = try client.nextPageSync(.{ .cursor = cur, .sequence = seq, .size = 10 }, null);
        defer empty_p.release();
        try std.testing.expect(empty_p.value() == .search);
        try std.testing.expectEqual(@as(usize, 0), empty_p.value().search.hits.len);
        try std.testing.expectEqual(@as(u64, 72), empty_p.value().search.count);

        try std.testing.expectEqual(full.value().search.hits.len, collected.items.len);
        for (full.value().search.hits, collected.items) |exp, got| {
            try std.testing.expectEqualStrings(exp.kind, got.kind);
            try std.testing.expectEqualStrings(exp.key, got.key);
            try std.testing.expectEqual(exp.score, got.score);
        }
        const cl = try client.closePageSync(cur, null);
        defer cl.release();
        try std.testing.expect(cl.value() == .page_closed);
    }

    // 2. Custom field sort (`price DESC, missing_first=true` with nulls & ties) + aggregates + `_source` hydration!
    {
        var sb = sdk.SearchBuilder.init(a);
        defer sb.deinit();
        try sb.addKind("alpha");
        {
            var qb = sdk.QueryBuilder.init(a);
            defer qb.deinit();
            const t1 = try qb.term("title", "burnish");
            try sb.setQueryPlan(try qb.build(t1));
        }
        {
            var ab = sdk.AnalyticsBuilder.init(a);
            defer ab.deinit();
            const f_price = try ab.field("price", .i64);
            try ab.orderByValue(f_price.ref(), true, true);
            try ab.orderByScore(true);
            try ab.aggregate(.count, f_price.ref(), .selected);
            try sb.setAnalytics(try ab.build());
        }
        try sb.setSource(.{ .enabled = true });
        sb.setMode(.fresh);
        sb.setLimit(200);
        const full = try client.searchSync(try sb.build(), null);
        defer full.release();
        try std.testing.expect(full.value() == .search);
        const exp_agg_count = full.value().search.aggregates[0].count;
        try std.testing.expectEqual(@as(u64, 64), exp_agg_count);

        sb.setLimit(10);
        sb.setPage(30 * std.time.ns_per_s);
        const p1 = try client.searchSync(try sb.build(), null);
        defer p1.release();
        try std.testing.expect(p1.value() == .search);
        const cur = try a.dupe(u8, p1.value().search.page.?.cursor);
        defer a.free(cur);

        var collected: std.ArrayList(HitSnap) = .empty;
        defer {
            for (collected.items) |h| h.deinit(a);
            collected.deinit(a);
        }
        for (p1.value().search.hits) |h| {
            try std.testing.expect(h.source_json != null);
            try collected.append(a, .{ .kind = try a.dupe(u8, h.kind), .key = try a.dupe(u8, h.key), .score = h.score, .source_present = true });
        }
        var seq: u64 = 2;
        while (seq <= 9) : (seq += 1) {
            const np = try client.nextPageSync(.{ .cursor = cur, .sequence = seq, .size = 10 }, null);
            defer np.release();
            try std.testing.expect(np.value() == .search);
            try std.testing.expectEqual(@as(u64, 72), np.value().search.count);
            try std.testing.expectEqual(exp_agg_count, np.value().search.aggregates[0].count);
            for (np.value().search.hits) |h| {
                // Every page hit must be hydrated cleanly (`hydrate_skip = 0` under keyset mode!)
                try std.testing.expect(h.source_json != null);
                try collected.append(a, .{ .kind = try a.dupe(u8, h.kind), .key = try a.dupe(u8, h.key), .score = h.score, .source_present = true });
            }
        }
        try std.testing.expectEqual(full.value().search.hits.len, collected.items.len);
        for (full.value().search.hits, collected.items) |exp, got| {
            try std.testing.expectEqualStrings(exp.kind, got.kind);
            try std.testing.expectEqualStrings(exp.key, got.key);
            try std.testing.expectEqual(exp.score, got.score);
        }
        const cl = try client.closePageSync(cur, null);
        defer cl.release();
        try std.testing.expect(cl.value() == .page_closed);
    }

    // 3. Multi-kind (`alpha` + `beta`) across 4 shards / 2 nodes: keyset sweep matches exhaustive order bit-for-bit!
    {
        var sb = sdk.SearchBuilder.init(a);
        defer sb.deinit();
        try sb.addKind("alpha");
        try sb.addKind("beta");
        {
            var qb = sdk.QueryBuilder.init(a);
            defer qb.deinit();
            const t1 = try qb.term("title", "keyset");
            try sb.setQueryPlan(try qb.build(t1));
        }
        sb.setMode(.fresh);
        sb.setLimit(200);
        const full = try client.searchSync(try sb.build(), null);
        defer full.release();
        try std.testing.expect(full.value() == .search);
        try std.testing.expectEqual(@as(usize, 108), full.value().search.hits.len);

        sb.setLimit(15);
        sb.setPage(30 * std.time.ns_per_s);
        const p1 = try client.searchSync(try sb.build(), null);
        defer p1.release();
        const cur = try a.dupe(u8, p1.value().search.page.?.cursor);
        defer a.free(cur);

        var collected: std.ArrayList(HitSnap) = .empty;
        defer {
            for (collected.items) |h| h.deinit(a);
            collected.deinit(a);
        }
        for (p1.value().search.hits) |h| {
            try collected.append(a, .{ .kind = try a.dupe(u8, h.kind), .key = try a.dupe(u8, h.key), .score = h.score, .source_present = false });
        }
        var seq: u64 = 2;
        while (collected.items.len < 108) : (seq += 1) {
            const np = try client.nextPageSync(.{ .cursor = cur, .sequence = seq, .size = 15 }, null);
            defer np.release();
            try std.testing.expect(np.value() == .search);
            try std.testing.expect(np.value().search.hits.len > 0);
            for (np.value().search.hits) |h| {
                try collected.append(a, .{ .kind = try a.dupe(u8, h.kind), .key = try a.dupe(u8, h.key), .score = h.score, .source_present = false });
            }
        }
        try std.testing.expectEqual(full.value().search.hits.len, collected.items.len);
        for (full.value().search.hits, collected.items) |exp, got| {
            try std.testing.expectEqualStrings(exp.kind, got.kind);
            try std.testing.expectEqualStrings(exp.key, got.key);
            try std.testing.expectEqual(exp.score, got.score);
        }
        const cl = try client.closePageSync(cur, null);
        defer cl.release();
        try std.testing.expect(cl.value() == .page_closed);
    }

    // 4. `collapse` fallback preservation (`inner_hits = 2`, 6 categories paged 2 groups at a time)
    {
        var sb = sdk.SearchBuilder.init(a);
        defer sb.deinit();
        try sb.addKind("alpha");
        {
            var qb = sdk.QueryBuilder.init(a);
            defer qb.deinit();
            const t1 = try qb.term("title", "burnish");
            try sb.setQueryPlan(try qb.build(t1));
        }
        {
            var ab = sdk.AnalyticsBuilder.init(a);
            defer ab.deinit();
            const f_cat = try ab.field("cat", .string);
            try ab.collapse(f_cat.ref(), 2);
            try sb.setAnalytics(try ab.build());
        }
        sb.setMode(.fresh);
        sb.setLimit(2);
        sb.setPage(30 * std.time.ns_per_s);
        const p1 = try client.searchSync(try sb.build(), null);
        defer p1.release();
        try std.testing.expect(p1.value() == .search);
        try std.testing.expectEqual(@as(usize, 4), p1.value().search.hits.len);
        const cur = try a.dupe(u8, p1.value().search.page.?.cursor);
        defer a.free(cur);

        const p2 = try client.nextPageSync(.{ .cursor = cur, .sequence = 2, .size = 2 }, null);
        defer p2.release();
        try std.testing.expect(p2.value() == .search);
        try std.testing.expectEqual(@as(usize, 4), p2.value().search.hits.len);

        const p3 = try client.nextPageSync(.{ .cursor = cur, .sequence = 3, .size = 2 }, null);
        defer p3.release();
        try std.testing.expect(p3.value() == .search);
        try std.testing.expectEqual(@as(usize, 4), p3.value().search.hits.len);

        const cl = try client.closePageSync(cur, null);
        defer cl.release();
        try std.testing.expect(cl.value() == .page_closed);
    }

    // 5. Multi-kind paged search ordering on unprojected `.point` field present ONLY on `alpha` (missing on `beta`):
    //    must fall back safely without `CorruptFile` and match exhaustive single-shot parity!
    {
        var sb = sdk.SearchBuilder.init(a);
        defer sb.deinit();
        try sb.addKind("alpha");
        try sb.addKind("beta");
        {
            var qb = sdk.QueryBuilder.init(a);
            defer qb.deinit();
            const t1 = try qb.term("title", "keyset");
            try sb.setQueryPlan(try qb.build(t1));
        }
        {
            var ab = sdk.AnalyticsBuilder.init(a);
            defer ab.deinit();
            const f_pos = try ab.field("pos", .point);
            try ab.orderByValue(f_pos.ref(), false, false);
            try sb.setAnalytics(try ab.build());
        }
        sb.setMode(.fresh);
        sb.setLimit(200);
        const full = try client.searchSync(try sb.build(), null);
        defer full.release();
        try std.testing.expect(full.value() == .search);
        try std.testing.expectEqual(@as(usize, 108), full.value().search.hits.len);

        sb.setLimit(20);
        sb.setPage(30 * std.time.ns_per_s);
        const p1 = try client.searchSync(try sb.build(), null);
        defer p1.release();
        try std.testing.expect(p1.value() == .search);
        const cur = try a.dupe(u8, p1.value().search.page.?.cursor);
        defer a.free(cur);

        var collected: std.ArrayList(HitSnap) = .empty;
        defer {
            for (collected.items) |h| h.deinit(a);
            collected.deinit(a);
        }
        for (p1.value().search.hits) |h| {
            try collected.append(a, .{ .kind = try a.dupe(u8, h.kind), .key = try a.dupe(u8, h.key), .score = h.score, .source_present = false });
        }
        var seq: u64 = 2;
        while (collected.items.len < 108) : (seq += 1) {
            const np = try client.nextPageSync(.{ .cursor = cur, .sequence = seq, .size = 20 }, null);
            defer np.release();
            try std.testing.expect(np.value() == .search);
            for (np.value().search.hits) |h| {
                try collected.append(a, .{ .kind = try a.dupe(u8, h.kind), .key = try a.dupe(u8, h.key), .score = h.score, .source_present = false });
            }
        }
        try std.testing.expectEqual(full.value().search.hits.len, collected.items.len);
        for (full.value().search.hits, collected.items) |exp, got| {
            try std.testing.expectEqualStrings(exp.kind, got.kind);
            try std.testing.expectEqualStrings(exp.key, got.key);
        }
        const cl = try client.closePageSync(cur, null);
        defer cl.release();
        try std.testing.expect(cl.value() == .page_closed);
    }

    // 6. Selective-root relation-join (`alpha.in_beta -> beta`) paged across 2 shards (local + remote):
    //    verifies keyset pagination + root SIP continuity (`can_probe_root` enabled on Page 2+)!
    {
        var sb = sdk.SearchBuilder.init(a);
        defer sb.deinit();
        try sb.addKind("alpha");
        {
            var qb = sdk.QueryBuilder.init(a);
            defer qb.deinit();
            const t1 = try qb.term("title", "engine");
            try sb.setQueryPlan(try qb.build(t1));
        }
        {
            var rb = sdk.RelationBuilder.init(a);
            defer rb.deinit();
            const st = try rb.outgoing(null, "in_beta", "beta", null, .{});
            const ex = try rb.condExists(st, null);
            try rb.setRoot(ex);
            try sb.setRelations(try rb.build());
        }
        sb.setMode(.fresh);
        sb.setLimit(100);
        const full = try client.searchSync(try sb.build(), null);
        defer full.release();
        try std.testing.expect(full.value() == .search);
        try std.testing.expectEqual(@as(usize, 18), full.value().search.hits.len);

        sb.setLimit(5);
        sb.setPage(30 * std.time.ns_per_s);
        const p1 = try client.searchSync(try sb.build(), null);
        defer p1.release();
        try std.testing.expect(p1.value() == .search);
        const cur = try a.dupe(u8, p1.value().search.page.?.cursor);
        defer a.free(cur);

        var collected: std.ArrayList(HitSnap) = .empty;
        defer {
            for (collected.items) |h| h.deinit(a);
            collected.deinit(a);
        }
        for (p1.value().search.hits) |h| {
            try collected.append(a, .{ .kind = try a.dupe(u8, h.kind), .key = try a.dupe(u8, h.key), .score = h.score, .source_present = false });
        }
        var seq: u64 = 2;
        while (collected.items.len < 18) : (seq += 1) {
            const np = try client.nextPageSync(.{ .cursor = cur, .sequence = seq, .size = 5 }, null);
            defer np.release();
            try std.testing.expect(np.value() == .search);
            for (np.value().search.hits) |h| {
                try collected.append(a, .{ .kind = try a.dupe(u8, h.kind), .key = try a.dupe(u8, h.key), .score = h.score, .source_present = false });
            }
        }
        try std.testing.expectEqual(full.value().search.hits.len, collected.items.len);
        for (full.value().search.hits, collected.items) |exp, got| {
            try std.testing.expectEqualStrings(exp.kind, got.kind);
            try std.testing.expectEqualStrings(exp.key, got.key);
            try std.testing.expectEqual(exp.score, got.score);
        }
        const cl = try client.closePageSync(cur, null);
        defer cl.release();
        try std.testing.expect(cl.value() == .page_closed);
    }

    try std.testing.expectEqual(@as(usize, 0), nodes[0].?.page_store.activeCount());
    try std.testing.expectEqual(@as(usize, 0), nodes[0].?.page_store.currentCachedBytes());
}

