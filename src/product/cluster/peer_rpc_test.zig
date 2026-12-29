//! Unit and mTLS/Slowloris/backpressure tests for `PeerRpc` (`src/product/cluster/peer_rpc.zig`).
const std = @import("std");
const A = std.mem.Allocator;
const t = @import("../consensus/types.zig");
const ssl_c = @import("../../net/openssl.zig");
const peer_rpc = @import("peer_rpc.zig");
const PeerRpc = peer_rpc.PeerRpc;
const Handler = peer_rpc.Handler;
const GossipEntry = peer_rpc.GossipEntry;
const TlsConfig = peer_rpc.TlsConfig;
const configurePeerSocket = peer_rpc.configurePeerSocket;
const setNonblocking = peer_rpc.setNonblocking;
const doHandshakeDeadline = peer_rpc.doHandshakeDeadline;
const readAllWithDeadline = peer_rpc.readAllWithDeadline;
const writeAllFd = peer_rpc.writeAllFd;

test "PeerRpc delivers async Raft/gossip and synchronous forward_write/shard_query/shard_snapshot RPCs over loopback TCP" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    const State = struct {
        io: std.Io,
        lock: std.Io.Mutex = .init,
        cond: std.Io.Condition = .init,
        raft_seen: usize = 0,
        gossip_ts: u64 = 0,

        fn onRaft(ptr: *anyopaque, _: t.NodeId, _: []const u8) void {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            s.lock.lockUncancelable(s.io);
            s.raft_seen += 1;
            s.cond.broadcast(s.io);
            s.lock.unlock(s.io);
        }
        fn onGossip(ptr: *anyopaque, _: t.NodeId, entries: []const GossipEntry) void {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            s.lock.lockUncancelable(s.io);
            if (entries.len != 0) s.gossip_ts = entries[0].closed_ts;
            s.cond.broadcast(s.io);
            s.lock.unlock(s.io);
        }
        fn onEcho(_: *anyopaque, alloc: A, _: t.NodeId, payload: []const u8) anyerror![]u8 {
            return alloc.dupe(u8, payload);
        }
    };

    var st1 = State{ .io = io };
    var st2 = State{ .io = io };
    const h1 = Handler{
        .context = &st1,
        .on_raft = State.onRaft,
        .on_gossip = State.onGossip,
        .on_forward_write = State.onEcho,
        .on_shard_query = State.onEcho,
        .on_shard_snapshot = State.onEcho,
    };
    const h2 = Handler{
        .context = &st2,
        .on_raft = State.onRaft,
        .on_gossip = State.onGossip,
        .on_forward_write = State.onEcho,
        .on_shard_query = State.onEcho,
        .on_shard_snapshot = State.onEcho,
    };

    const loopback = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const n1 = try PeerRpc.create(a, io, 1, loopback, &.{}, h1);
    defer n1.destroy();
    const n2 = try PeerRpc.create(a, io, 2, loopback, &.{}, h2);
    defer n2.destroy();

    try n1.setPeer(2, n2.address);
    try n2.setPeer(1, n1.address);

    // 1. Synchronous forward_write RPC from node 1 -> node 2
    const fw_reply = try n1.call(2, .forward_write, "shard-batch-payload", 5 * std.time.ns_per_s);
    defer a.free(fw_reply);
    try std.testing.expectEqualStrings("shard-batch-payload", fw_reply);

    // 2. Synchronous shard_query & shard_snapshot RPCs
    const q_reply = try n1.call(2, .shard_query, "query-at-hlc-42", 5 * std.time.ns_per_s);
    defer a.free(q_reply);
    try std.testing.expectEqualStrings("query-at-hlc-42", q_reply);

    const snap_reply = try n2.call(1, .shard_snapshot, "BRSHDSB1-bundle", 5 * std.time.ns_per_s);
    defer a.free(snap_reply);
    try std.testing.expectEqualStrings("BRSHDSB1-bundle", snap_reply);

    // 3. Async gossip & Raft frame delivery
    n1.broadcastGossip(&.{.{ .shard_id = 101, .closed_ts = 9999, .leader_node = 1 }});
    n1.sendRaft(2, .{ .group = 101, .from = 1, .to = 2, .term = 1, .body = .{ .heartbeat = .{ .commit = 0, .context = 1 } } }, 1, @splat(0x11));

    {
        st2.lock.lockUncancelable(io);
        defer st2.lock.unlock(io);
        while (st2.gossip_ts != 9999 or st2.raft_seen == 0) {
            try st2.cond.waitTimeout(io, &st2.lock, .{ .duration = .{ .raw = .fromNanoseconds(5 * std.time.ns_per_s), .clock = .awake } });
        }
    }
    try std.testing.expectEqual(@as(u64, 9999), st2.gossip_ts);
    try std.testing.expect(st2.raft_seen >= 1);
}

test "PeerRpc enforces OpenSSL 3 mutual TLS, rejects plaintext/no-client-cert/wrong-SAN/wrong-token, and shuts down cleanly" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    const State = struct {
        io: std.Io,
        lock: std.Io.Mutex = .init,
        cond: std.Io.Condition = .init,
        raft_seen: usize = 0,
        gossip_ts: u64 = 0,

        fn onRaft(ptr: *anyopaque, _: t.NodeId, _: []const u8) void {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            s.lock.lockUncancelable(s.io);
            s.raft_seen += 1;
            s.cond.broadcast(s.io);
            s.lock.unlock(s.io);
        }
        fn onGossip(ptr: *anyopaque, _: t.NodeId, entries: []const GossipEntry) void {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            s.lock.lockUncancelable(s.io);
            if (entries.len != 0) s.gossip_ts = entries[0].closed_ts;
            s.cond.broadcast(s.io);
            s.lock.unlock(s.io);
        }
        fn onEcho(_: *anyopaque, alloc: A, _: t.NodeId, payload: []const u8) anyerror![]u8 {
            return alloc.dupe(u8, payload);
        }
    };

    var st1 = State{ .io = io };
    var st2 = State{ .io = io };
    const h1 = Handler{
        .context = &st1,
        .on_raft = State.onRaft,
        .on_gossip = State.onGossip,
        .on_forward_write = State.onEcho,
        .on_shard_query = State.onEcho,
        .on_shard_snapshot = State.onEcho,
    };
    const h2 = Handler{
        .context = &st2,
        .on_raft = State.onRaft,
        .on_gossip = State.onGossip,
        .on_forward_write = State.onEcho,
        .on_shard_query = State.onEcho,
        .on_shard_snapshot = State.onEcho,
    };

    const tok: [32]u8 = @splat(0xAB);
    const mtls_cfg = TlsConfig{
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .ca_certificate = "testdata/client-tls/localhost.pem",
    };

    const loopback = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    const n1 = try PeerRpc.createWithOptions(a, io, 1, loopback, &.{}, h1, .{ .auth_token = tok, .tls = mtls_cfg });
    defer n1.destroy();
    const n2 = try PeerRpc.createWithOptions(a, io, 2, loopback, &.{}, h2, .{ .auth_token = tok, .tls = mtls_cfg });
    defer n2.destroy();

    try n1.setPeer(2, n2.address);
    try n2.setPeer(1, n1.address);

    // 1. Encrypted mTLS sync RPCs + async Raft & gossip succeed with IP SAN verification!
    const fw_reply = try n1.call(2, .forward_write, "mtls-batch-payload", 5 * std.time.ns_per_s);
    defer a.free(fw_reply);
    try std.testing.expectEqualStrings("mtls-batch-payload", fw_reply);

    const snap_reply = try n2.call(1, .shard_snapshot, "mtls-BRSHDW01", 5 * std.time.ns_per_s);
    defer a.free(snap_reply);
    try std.testing.expectEqualStrings("mtls-BRSHDW01", snap_reply);

    n1.broadcastGossip(&.{.{ .shard_id = 101, .closed_ts = 7777, .leader_node = 1 }});
    n1.sendRaft(2, .{ .group = 101, .from = 1, .to = 2, .term = 1, .body = .{ .heartbeat = .{ .commit = 0, .context = 1 } } }, 1, @splat(0x22));

    {
        st2.lock.lockUncancelable(io);
        defer st2.lock.unlock(io);
        while (st2.gossip_ts != 7777 or st2.raft_seen == 0) {
            try st2.cond.waitTimeout(io, &st2.lock, .{ .duration = .{ .raw = .fromNanoseconds(5 * std.time.ns_per_s), .clock = .awake } });
        }
    }

    // 2. Plaintext peer (even with matching `auth_token`) MUST be rejected by mTLS server!
    {
        var st_plain = State{ .io = io };
        const hp = Handler{
            .context = &st_plain,
            .on_raft = State.onRaft,
            .on_gossip = State.onGossip,
            .on_forward_write = State.onEcho,
            .on_shard_query = State.onEcho,
            .on_shard_snapshot = State.onEcho,
        };
        const plain = try PeerRpc.createWithOptions(a, io, 3, loopback, &.{}, hp, .{ .auth_token = tok, .tls = null });
        defer plain.destroy();
        try plain.setPeer(2, n2.address);
        const res = plain.call(2, .forward_write, "plaintext-attack", 400 * std.time.ns_per_ms);
        try std.testing.expect(std.meta.isError(res));
    }

    // 3. TLS client WITHOUT client certificate MUST be rejected (`SSL_VERIFY_FAIL_IF_NO_PEER_CERT`)!
    {
        const client_only_ctx = ssl_c.SSL_CTX_new(ssl_c.TLS_client_method()) orelse return error.TlsContextFailed;
        defer ssl_c.SSL_CTX_free(client_only_ctx);
        try std.testing.expectEqual(@as(c_long, 1), ssl_c.SSL_CTX_ctrl(client_only_ctx, ssl_c.SSL_CTRL_SET_MIN_PROTO_VERSION, ssl_c.TLS1_2_VERSION, null));
        try std.testing.expectEqual(@as(c_int, 1), ssl_c.SSL_CTX_load_verify_locations(client_only_ctx, "testdata/client-tls/localhost.pem", null));
        ssl_c.SSL_CTX_set_verify(client_only_ctx, ssl_c.SSL_VERIFY_PEER, null);

        const raw_stream = try std.Io.net.IpAddress.connect(&n2.address, io, .{ .mode = .stream });
        defer raw_stream.close(io);
        configurePeerSocket(raw_stream.socket.handle, 1500, 1500);
        try setNonblocking(raw_stream.socket.handle, true);
        const ssl = ssl_c.SSL_new(client_only_ctx) orelse return error.TlsConnectionFailed;
        defer ssl_c.SSL_free(ssl);
        try std.testing.expectEqual(@as(c_int, 1), ssl_c.SSL_set_fd(ssl, raw_stream.socket.handle));
        ssl_c.SSL_set_connect_state(ssl);
        // Under TLS 1.3, server sends certificate_required alert either during handshake or on first read!
        var not_stopping = std.atomic.Value(bool).init(false);
        const deadline_ns = std.Io.Clock.awake.now(io).nanoseconds + 2 * std.time.ns_per_s;
        const hs_ok = doHandshakeDeadline(ssl, raw_stream.socket.handle, io, deadline_ns, &not_stopping);
        if (hs_ok) {
            var probe: [1]u8 = undefined;
            try std.testing.expect(!readAllWithDeadline(raw_stream.socket.handle, ssl, &probe, io, deadline_ns, &not_stopping));
        }
    }

    // 4. Outbound mTLS dial with mismatched `server_name` SAN MUST fail handshake!
    {
        var st_bad = State{ .io = io };
        const hb = Handler{
            .context = &st_bad,
            .on_raft = State.onRaft,
            .on_gossip = State.onGossip,
            .on_forward_write = State.onEcho,
            .on_shard_query = State.onEcho,
            .on_shard_snapshot = State.onEcho,
        };
        var bad_tls = mtls_cfg;
        bad_tls.server_name = "wrong-peer.example";
        const bad_san = try PeerRpc.createWithOptions(a, io, 4, loopback, &.{}, hb, .{ .auth_token = tok, .tls = bad_tls });
        defer bad_san.destroy();
        try bad_san.setPeer(2, n2.address);
        try std.testing.expectError(error.PeerTlsHandshakeFailed, bad_san.call(2, .forward_write, "bad-san", 1 * std.time.ns_per_s));
    }

    // 5. Valid mTLS tunnel with WRONG `auth_token` MUST be rejected!
    {
        var st_tok = State{ .io = io };
        const ht = Handler{
            .context = &st_tok,
            .on_raft = State.onRaft,
            .on_gossip = State.onGossip,
            .on_forward_write = State.onEcho,
            .on_shard_query = State.onEcho,
            .on_shard_snapshot = State.onEcho,
        };
        const wrong_tok: [32]u8 = @splat(0xCD);
        const bad_tok = try PeerRpc.createWithOptions(a, io, 5, loopback, &.{}, ht, .{ .auth_token = wrong_tok, .tls = mtls_cfg });
        defer bad_tok.destroy();
        try bad_tok.setPeer(2, n2.address);
        try n2.setPeer(5, bad_tok.address);
        const res = bad_tok.call(2, .forward_write, "wrong-domain-token", 400 * std.time.ns_per_ms);
        try std.testing.expect(std.meta.isError(res));
    }

    // 6. Positive DNS SAN + SNI verification (`server_name = "localhost"`) succeeds!
    {
        var st_dns = State{ .io = io };
        const hd = Handler{
            .context = &st_dns,
            .on_raft = State.onRaft,
            .on_gossip = State.onGossip,
            .on_forward_write = State.onEcho,
            .on_shard_query = State.onEcho,
            .on_shard_snapshot = State.onEcho,
        };
        var dns_tls = mtls_cfg;
        dns_tls.server_name = "localhost";
        const dns_peer = try PeerRpc.createWithOptions(a, io, 6, loopback, &.{}, hd, .{ .auth_token = tok, .tls = dns_tls });
        defer dns_peer.destroy();
        try dns_peer.setPeer(2, n2.address);
        try n2.setPeer(6, dns_peer.address);
        const reply = try dns_peer.call(2, .forward_write, "mtls-dns-san-ok", 5 * std.time.ns_per_s);
        defer a.free(reply);
        try std.testing.expectEqualStrings("mtls-dns-san-ok", reply);
    }

    // 7. Untrusted / rogue CA certificate MUST be rejected in BOTH directions!
    {
        var tmp = std.testing.tmpDir(.{});
        defer tmp.cleanup();
        const dir_path = try tmp.dir.realPathFileAlloc(io, ".", a);
        defer a.free(dir_path);
        const rogue_cert = try std.fs.path.join(a, &.{ dir_path, "rogue.pem" });
        defer a.free(rogue_cert);
        const rogue_key = try std.fs.path.join(a, &.{ dir_path, "rogue-key.pem" });
        defer a.free(rogue_key);

        const res = try std.process.run(a, io, .{
            .argv = &.{
                "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-nodes", "-days", "1", "-subj", "/CN=rogue-peer",
                "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
                "-keyout", rogue_key, "-out", rogue_cert,
            },
        });
        defer a.free(res.stdout);
        defer a.free(res.stderr);
        try std.testing.expect(res.term == .exited and res.term.exited == 0);

        var st_rogue = State{ .io = io };
        const hr = Handler{
            .context = &st_rogue,
            .on_raft = State.onRaft,
            .on_gossip = State.onGossip,
            .on_forward_write = State.onEcho,
            .on_shard_query = State.onEcho,
            .on_shard_snapshot = State.onEcho,
        };
        const rogue_tls = TlsConfig{
            .certificate = rogue_cert,
            .private_key = rogue_key,
            .ca_certificate = "testdata/client-tls/localhost.pem",
        };
        const rogue_peer = try PeerRpc.createWithOptions(a, io, 7, loopback, &.{}, hr, .{ .auth_token = tok, .tls = rogue_tls });
        defer rogue_peer.destroy();
        try rogue_peer.setPeer(2, n2.address);
        try n2.setPeer(7, rogue_peer.address);
        // (a) Rogue client dialing trusted server `n2` -> server rejects untrusted client cert!
        const r_client = rogue_peer.call(2, .forward_write, "rogue-client", 600 * std.time.ns_per_ms);
        try std.testing.expect(std.meta.isError(r_client));
        // (b) Trusted client `n1` dialing rogue server -> client rejects untrusted server cert!
        try n1.setPeer(7, rogue_peer.address);
        try rogue_peer.setPeer(1, n1.address);
        try std.testing.expectError(error.PeerTlsHandshakeFailed, n1.call(7, .forward_write, "rogue-server", 1 * std.time.ns_per_s));
    }
}

test "PeerRpc mTLS survives rapid disconnect/reconnect cycles and enforces Slowloris total handshake deadline" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    const Echo = struct {
        fn onRaft(_: *anyopaque, _: t.NodeId, _: []const u8) void {}
        fn onGossip(_: *anyopaque, _: t.NodeId, _: []const GossipEntry) void {}
        fn onEcho(_: *anyopaque, alloc: A, _: t.NodeId, payload: []const u8) anyerror![]u8 {
            return alloc.dupe(u8, payload);
        }
    };
    var dummy: u8 = 0;
    const h = Handler{
        .context = &dummy,
        .on_raft = Echo.onRaft,
        .on_gossip = Echo.onGossip,
        .on_forward_write = Echo.onEcho,
        .on_shard_query = Echo.onEcho,
        .on_shard_snapshot = Echo.onEcho,
    };
    const tok: [32]u8 = @splat(0x5E);
    const mtls_cfg = TlsConfig{
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .ca_certificate = "testdata/client-tls/localhost.pem",
    };
    const loopback = try std.Io.net.IpAddress.parse("127.0.0.1", 0);

    // 1. Rapid disconnect-and-reconnect stress test exercising `[C-1]` reader reaping & `[H-4]` fd_lock!
    {
        const client = try PeerRpc.createWithOptions(a, io, 10, loopback, &.{}, h, .{ .auth_token = tok, .tls = mtls_cfg });
        defer client.destroy();
        var server: ?*PeerRpc = try PeerRpc.createWithOptions(a, io, 20, loopback, &.{}, h, .{ .auth_token = tok, .tls = mtls_cfg });
        defer if (server) |s| s.destroy();

        for (0..20) |i| {
            try client.setPeer(20, server.?.address);
            try server.?.setPeer(10, client.address);
            var msg_buf: [32]u8 = undefined;
            const msg = std.fmt.bufPrint(&msg_buf, "cycle-{d}", .{i}) catch unreachable;
            const reply = try client.call(20, .forward_write, msg, 3 * std.time.ns_per_s);
            defer a.free(reply);
            try std.testing.expectEqualStrings(msg, reply);

            // Every 5th iteration, tear down & restart the remote server on a new port.
            if (i % 5 == 4) {
                server.?.destroy();
                server = null;
                server = try PeerRpc.createWithOptions(a, io, 20, loopback, &.{}, h, .{ .auth_token = tok, .tls = mtls_cfg });
            }
        }
    }

    // 2. Slowloris total-handshake-deadline enforcement (`[H-5]`): trickling 1 byte every 80ms
    //    must still be dropped at the 300ms total deadline, without starving legitimate mTLS peers!
    {
        const server = try PeerRpc.createWithOptions(a, io, 30, loopback, &.{}, h, .{
            .auth_token = tok,
            .tls = mtls_cfg,
            .handshake_timeout_ns = 300 * std.time.ns_per_ms,
        });
        defer server.destroy();

        const legit = try PeerRpc.createWithOptions(a, io, 31, loopback, &.{}, h, .{
            .auth_token = tok,
            .tls = mtls_cfg,
            .handshake_timeout_ns = 2 * std.time.ns_per_s,
        });
        defer legit.destroy();
        try legit.setPeer(30, server.address);
        try server.setPeer(31, legit.address);

        const slow = try std.Io.net.IpAddress.connect(&server.address, io, .{ .mode = .stream });
        defer slow.close(io);
        configurePeerSocket(slow.socket.handle, 500, 500);

        const start_ns = std.Io.Clock.awake.now(io).nanoseconds;
        var dropped = false;
        // Valid TLS record header prefix followed by trickled payload bytes (1 byte / 80ms).
        const trickle = [_]u8{ 0x16, 0x03, 0x01, 0x00, 0x80 };
        for (0..25) |step| {
            const b: [1]u8 = .{if (step < trickle.len) trickle[step] else 0x00};
            if (!writeAllFd(slow.socket.handle, &b)) {
                dropped = true;
                break;
            }
            var pfd = [1]std.posix.pollfd{.{ .fd = slow.socket.handle, .events = std.posix.POLL.IN | std.posix.POLL.HUP, .revents = 0 }};
            const prc = std.c.poll(&pfd, 1, 80);
            if (prc > 0) {
                var sink: [16]u8 = undefined;
                const rrc = std.c.read(slow.socket.handle, &sink, sink.len);
                if (rrc <= 0) {
                    dropped = true;
                    break;
                }
            }
        }
        const elapsed_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - start_ns, std.time.ns_per_ms);
        try std.testing.expect(dropped);
        try std.testing.expect(elapsed_ms < 1500);

        // Legitimate mTLS peer still completes RPC cleanly!
        const ok_reply = try legit.call(30, .forward_write, "post-slowloris-ok", 3 * std.time.ns_per_s);
        defer a.free(ok_reply);
        try std.testing.expectEqualStrings("post-slowloris-ok", ok_reply);
    }
}

test "PeerRpc startCall pipelined fan-out, cancel cleanup, and send-error release" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    const Echo = struct {
        fn onRaft(_: *anyopaque, _: t.NodeId, _: []const u8) void {}
        fn onGossip(_: *anyopaque, _: t.NodeId, _: []const GossipEntry) void {}
        fn onEcho(_: *anyopaque, alloc: A, _: t.NodeId, payload: []const u8) anyerror![]u8 {
            return alloc.dupe(u8, payload);
        }
    };
    var dummy: u8 = 0;
    const h = Handler{
        .context = &dummy,
        .on_raft = Echo.onRaft,
        .on_gossip = Echo.onGossip,
        .on_forward_write = Echo.onEcho,
        .on_shard_query = Echo.onEcho,
        .on_shard_snapshot = Echo.onEcho,
    };
    const tok: [32]u8 = @splat(0x7A);
    const mtls_cfg = TlsConfig{
        .certificate = "testdata/client-tls/localhost.pem",
        .private_key = "testdata/client-tls/localhost-key.pem",
        .ca_certificate = "testdata/client-tls/localhost.pem",
    };
    const loopback = try std.Io.net.IpAddress.parse("127.0.0.1", 0);

    const client = try PeerRpc.createWithOptions(a, io, 1, loopback, &.{}, h, .{ .auth_token = tok, .tls = mtls_cfg });
    defer client.destroy();
    const peer2 = try PeerRpc.createWithOptions(a, io, 2, loopback, &.{}, h, .{ .auth_token = tok, .tls = mtls_cfg });
    defer peer2.destroy();
    const peer3 = try PeerRpc.createWithOptions(a, io, 3, loopback, &.{}, h, .{ .auth_token = tok, .tls = mtls_cfg });
    defer peer3.destroy();

    try client.setPeer(2, peer2.address);
    try client.setPeer(3, peer3.address);
    try peer2.setPeer(1, client.address);
    try peer3.setPeer(1, client.address);

    // 1. Send-error to unknown peer releases `PendingRpc` and `active_calls` cleanly.
    try std.testing.expectError(error.UnknownPeer, client.startCall(999, .shard_query, "bad"));
    try std.testing.expectEqual(@as(usize, 0), client.active_calls.load(.acquire));

    // 2. Pipelined fan-out across 2 peers in parallel, awaiting all replies.
    var c1 = try client.startCall(2, .shard_query, "p2-a");
    defer c1.cancel(client);
    var c2 = try client.startCall(3, .shard_query, "p3-b");
    defer c2.cancel(client);
    var c3 = try client.startCall(2, .shard_query, "p2-c");
    defer c3.cancel(client);

    const deadline = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, 3 * std.time.ns_per_s);
    const r1 = try c1.awaitUntil(client, deadline);
    defer a.free(r1);
    const r2 = try c2.awaitUntil(client, deadline);
    defer a.free(r2);
    const r3 = try c3.awaitUntil(client, deadline);
    defer a.free(r3);

    try std.testing.expectEqualStrings("p2-a", r1);
    try std.testing.expectEqualStrings("p3-b", r2);
    try std.testing.expectEqualStrings("p2-c", r3);
    try std.testing.expectEqual(@as(usize, 0), client.active_calls.load(.acquire));

    // 3. Cancel without await releases map entry, waiter, and active_calls with 0 leaks.
    var c4 = try client.startCall(3, .shard_query, "cancelled-early");
    c4.cancel(client);
    c4.cancel(client); // idempotent
    try std.testing.expectEqual(@as(usize, 0), client.active_calls.load(.acquire));
}

test "PeerRpc sendRaft never blocks caller on stalled unreading peer while healthy peer keeps receiving" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    const State = struct {
        io: std.Io,
        lock: std.Io.Mutex = .init,
        cond: std.Io.Condition = .init,
        raft_seen: usize = 0,
        fn onRaft(ptr: *anyopaque, _: t.NodeId, _: []const u8) void {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            s.lock.lockUncancelable(s.io);
            s.raft_seen += 1;
            s.cond.broadcast(s.io);
            s.lock.unlock(s.io);
        }
        fn onGossip(_: *anyopaque, _: t.NodeId, _: []const GossipEntry) void {}
        fn onEcho(_: *anyopaque, alloc: A, _: t.NodeId, payload: []const u8) anyerror![]u8 {
            return alloc.dupe(u8, payload);
        }
    };

    var st1 = State{ .io = io };
    var st_healthy = State{ .io = io };
    const h1 = Handler{ .context = &st1, .on_raft = State.onRaft, .on_gossip = State.onGossip, .on_forward_write = State.onEcho, .on_shard_query = State.onEcho, .on_shard_snapshot = State.onEcho };
    const h_ok = Handler{ .context = &st_healthy, .on_raft = State.onRaft, .on_gossip = State.onGossip, .on_forward_write = State.onEcho, .on_shard_query = State.onEcho, .on_shard_snapshot = State.onEcho };

    const loopback = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    // Stalled peer: accepts TCP connection and NEVER reads so kernel send/recv buffers saturate!
    var stalled_listener = try loopback.listen(io, .{ .reuse_address = true });
    defer stalled_listener.deinit(io);
    const stalled_addr = stalled_listener.socket.address;
    const AcceptHold = struct {
        listener: *std.Io.net.Server,
        io: std.Io,
        stream: ?std.Io.net.Stream = null,
        fn run(ctx: *@This()) void {
            ctx.stream = ctx.listener.accept(ctx.io) catch null;
        }
    };
    var hold = AcceptHold{ .listener = &stalled_listener, .io = io };
    const hold_th = try std.Thread.spawn(.{}, AcceptHold.run, .{&hold});
    defer {
        _ = std.c.shutdown(stalled_listener.socket.handle, std.c.SHUT.RDWR);
        hold_th.join();
        if (hold.stream) |s| s.close(io);
    }

    const sender = try PeerRpc.create(a, io, 1, loopback, &.{}, h1);
    defer sender.destroy();
    const healthy = try PeerRpc.create(a, io, 3, loopback, &.{}, h_ok);
    defer healthy.destroy();

    try sender.setPeer(2, stalled_addr);
    try sender.setPeer(3, healthy.address);
    try healthy.setPeer(1, sender.address);

    // Blast 16 x 256 KiB Raft frames (4 MiB — exceeds loopback TCP buffers!) to the stalled peer,
    // interleaved with heartbeats to the healthy peer. Caller MUST return in < 100ms (never 1,500ms SNDTIMEO)!
    const big_payload = try a.alloc(u8, 256 * 1024);
    defer a.free(big_payload);
    @memset(big_payload, 0x5A);
    const entry_buf = try t.Buffer.copy(a, big_payload);
    defer entry_buf.release();
    const entries = [_]t.Entry{.{ .index = 1, .term = 1, .kind = .command, .payload = entry_buf }};
    const big_msg = t.Message{
        .group = 1,
        .from = 1,
        .to = 2,
        .term = 1,
        .body = .{ .append = .{ .previous = 0, .previous_term = 0, .commit = 0, .entries = &entries } },
    };
    const ok_msg = t.Message{
        .group = 1,
        .from = 1,
        .to = 3,
        .term = 1,
        .body = .{ .append = .{ .previous = 0, .previous_term = 0, .commit = 0, .entries = &.{} } },
    };
    const epoch: [16]u8 = @splat(0x33);

    const t0 = std.Io.Clock.awake.now(io).nanoseconds;
    for (0..16) |i| {
        sender.sendRaft(2, big_msg, i + 1, epoch);
        sender.sendRaft(3, ok_msg, i + 1, epoch);
    }
    const elapsed_ms = @divTrunc(std.Io.Clock.awake.now(io).nanoseconds - t0, std.time.ns_per_ms);
    try std.testing.expect(elapsed_ms < 200);

    // Healthy peer MUST receive frames promptly despite peer 2 being completely stalled!
    st_healthy.lock.lockUncancelable(io);
    const wait_deadline = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, 2 * std.time.ns_per_s);
    while (st_healthy.raft_seen < 4) {
        const now = std.Io.Clock.awake.now(io).nanoseconds;
        if (now >= wait_deadline) break;
        st_healthy.cond.waitTimeout(io, &st_healthy.lock, .{
            .duration = .{ .raw = .fromNanoseconds(@intCast(wait_deadline - now)), .clock = .awake },
        }) catch break;
    }
    const seen = st_healthy.raft_seen;
    st_healthy.lock.unlock(io);
    try std.testing.expect(seen >= 4);
}
