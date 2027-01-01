//! Executable Architectural Invariant Guards (`AGENTS.md §2, §5`).
//!
//! Aligns the model's fast test-feedback loop directly with Burnish's core
//! structural invariants (zero token overhead, < 5 ms execution):
//! 1. **Single-SSOT Invariant**: Every user field type except non-analyzed `.json`
//!    MUST strip Core `.store` (`native.field(i).stored == false`), including
//!    `offsets = true` `.text` and `.vector` (preventing ~0.8 GiB text duplication
//!    and ASCII vector JSON-stringify bloat), while preserving `isUserStored` across
//!    `schema_def` serialization and distinguishing `Schema.fingerprint`s.
//! 2. **Pure-Leaf `BodyGate` Lock-Order Invariant**: `ShardHandle.bodyReader()` MUST
//!    succeed on the same thread even while `ShardWorker.lock` is ALREADY held,
//!    mathematically preventing `work_exec.helpOneProgress()` self/AB-BA deadlocks,
//!    and MUST reject pre-reinstall `install_epoch` reads with `error.StaleSnapshot`.
const std = @import("std");
const envs = @import("../runtime/environment.zig");
const core_schema = @import("wimble_kernel").model.schema;
const Schema = @import("source/schema.zig").Schema;
const schema_def = @import("cluster/schema_def.zig");
const shard_engine = @import("shard/shard_engine.zig");
const body_store = @import("shard/body_store.zig");
const qt = @import("cluster/hlc_query_types.zig");

test "architecture guard: Single-SSOT strips Core .store across all non-JSON types and preserves user_stored across schema_def" {
    const a = std.testing.allocator;
    const env = try envs.Environment.create(a, std.testing.io, null);
    defer env.destroy() catch unreachable;

    var ms = core_schema.Schema.init(a);
    defer ms.deinit();
    _ = try ms.addField(.{ .name = "body_hl", .type = .text, .stored = true, .offsets = true });
    _ = try ms.addField(.{ .name = "body_fast", .type = .text, .stored = true, .fast = true });
    _ = try ms.addField(.{ .name = "body_unstored", .type = .text, .stored = false, .offsets = true });
    _ = try ms.addField(.{ .name = "tag", .type = .string, .stored = true, .fast = true });
    _ = try ms.addField(.{ .name = "count", .type = .u64, .stored = true });
    _ = try ms.addField(.{ .name = "ratio", .type = .f64, .stored = true });
    _ = try ms.addField(.{ .name = "flag", .type = .boolean, .stored = true });
    _ = try ms.addField(.{ .name = "blob", .type = .binary, .indexed = false, .stored = true });
    _ = try ms.addField(.{ .name = "addr", .type = .ip, .stored = true });
    _ = try ms.addField(.{ .name = "ts", .type = .date, .stored = true });
    _ = try ms.addField(.{ .name = "loc", .type = .geo_point, .stored = true });
    _ = try ms.addField(.{ .name = "vec_dense", .type = .vector, .dimensions = 4, .stored = true });
    _ = try ms.addField(.{ .name = "vec_sparse", .type = .vector, .vector_kind = .sparse, .metric = .dot, .stored = true });
    _ = try ms.addField(.{ .name = "json_analyzed", .type = .json, .stored = true, .offsets = true, .json_options = .{ .analyzed_strings = true } });
    _ = try ms.addField(.{ .name = "json_plain", .type = .json, .stored = true, .json_options = .{ .analyzed_strings = false } });

    const sch = try Schema.create(env, "doc", &ms, &.{.{ .name = "owner", .target_kind = "user" }});
    defer sch.release();

    const native = sch.native.borrow();
    for (0..sch.user_fields) |i| {
        const fid: u16 = @intCast(i);
        const def = native.field(fid);
        const is_plain_json = def.type == .json and !def.json_options.analyzed_strings;
        if (is_plain_json) {
            try std.testing.expect(def.stored);
        } else {
            // Every other field type MUST NOT duplicate into Core `.store`!
            try std.testing.expect(!def.stored);
        }
        const expected_user_stored = !std.mem.eql(u8, def.name, "body_unstored");
        try std.testing.expectEqual(expected_user_stored, sch.isUserStored(fid));
    }

    // Verify `schema_def` serialization round-trip (`BRSCHM01`) preserves `isUserStored` AND `fingerprint`!
    const encoded = try schema_def.Definition.encodeSingleSchema(a, sch);
    defer a.free(encoded);

    const decoded = try schema_def.Definition.decodeSingleSchema(env, encoded, &.{});
    defer decoded.release();

    try std.testing.expectEqualSlices(u8, &sch.fingerprint, &decoded.fingerprint);
    for (0..sch.user_fields) |i| {
        const fid: u16 = @intCast(i);
        try std.testing.expectEqual(sch.isUserStored(fid), decoded.isUserStored(fid));
        try std.testing.expectEqual(native.field(fid).stored, decoded.native.borrow().field(fid).stored);
    }

    // Verify toggling `stored: true <-> false` produces a distinct `Schema.fingerprint`!
    var ms_a = core_schema.Schema.init(a);
    defer ms_a.deinit();
    _ = try ms_a.addField(.{ .name = "body", .type = .text, .stored = true, .offsets = true });
    var ms_b = core_schema.Schema.init(a);
    defer ms_b.deinit();
    _ = try ms_b.addField(.{ .name = "body", .type = .text, .stored = false, .offsets = true });

    const sch_a = try Schema.create(env, "doc", &ms_a, &.{});
    defer sch_a.release();
    const sch_b = try Schema.create(env, "doc", &ms_b, &.{});
    defer sch_b.release();
    try std.testing.expect(!std.mem.eql(u8, &sch_a.fingerprint, &sch_b.fingerprint));
}

test "architecture guard: ShardHandle.bodyReader never acquires ShardWorker.lock and fences stale reinstall epochs" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var gate = body_store.BodyGate{};
    var eng = try shard_engine.ShardEngine.open(a, io, tmp.dir, 1, 64 * 1024);
    defer eng.deinit();
    eng.bodies.gate = &gate;

    const payload = "canonical-single-ssot-payload-0123456789abcdef-0123456789abcdef-0123456789abcdef";
    const ref = try eng.bodies.append(payload);
    try eng.bodies.flush();

    // Hold `worker_lock` ON THIS EXACT THREAD to simulate `ShardApplyJob` holding
    // `ShardWorker.lock` while calling `work_exec.helpOneProgress()`!
    // If `bodyReader` ever touches `ShardHandle.lock`, this immediately self-deadlocks!
    var worker_lock = std.Io.Mutex.init;
    worker_lock.lockUncancelable(io);
    defer worker_lock.unlock(io);

    const epoch0 = gate.currentInstallEpoch();
    const sh = qt.ShardHandle{
        .shard_id = 1,
        .engine = &eng,
        .lock = &worker_lock,
        .io = io,
        .body_gate = &gate,
        .body_install_epoch = epoch0,
    };
    const br = sh.bodyReader();
    const got = try br.read_fn(br.ctx, a, ref);
    defer a.free(got);
    try std.testing.expectEqualStrings(payload, got);

    // Simulate a hot snapshot reinstall bumping `install_epoch`: pre-reinstall handle
    // MUST deterministically fail with `error.StaleSnapshot` instead of reading replaced bytes!
    gate.beginReinstall(io);
    gate.endReinstall(io);
    try std.testing.expectError(error.StaleSnapshot, br.read_fn(br.ctx, a, ref));
}

test "architecture guard: Wimble kernel is consumed via external package (no duplicate local src/core or src/vendor)" {
    const io = std.testing.io;
    try std.testing.expectError(error.FileNotFound, std.Io.Dir.cwd().openDir(io, "src/core", .{}));
    try std.testing.expectError(error.FileNotFound, std.Io.Dir.cwd().openDir(io, "src/vendor/mecab_ko", .{}));
    try std.testing.expectError(error.FileNotFound, std.Io.Dir.cwd().openFile(io, "src/lib.zig", .{}));
}

fn scanGatewayTreeForForbiddenImports(a: std.mem.Allocator, io: std.Io, dir: std.Io.Dir, rel_prefix: []const u8) !usize {
    var checked: usize = 0;
    var iter = dir.iterate();
    while (try iter.next(io)) |entry| {
        const rel = if (rel_prefix.len == 0)
            try a.dupe(u8, entry.name)
        else
            try std.fmt.allocPrint(a, "{s}/{s}", .{ rel_prefix, entry.name });
        defer a.free(rel);

        switch (entry.kind) {
            .directory => {
                var sub = try dir.openDir(io, entry.name, .{ .iterate = true });
                defer sub.close(io);
                checked += try scanGatewayTreeForForbiddenImports(a, io, sub, rel);
            },
            .file => {
                if (!std.mem.endsWith(u8, entry.name, ".zig")) continue;
                const f = try dir.openFile(io, entry.name, .{});
                defer f.close(io);
                const len = std.math.cast(usize, try f.length(io)) orelse return error.FileTooLarge;
                const src = try a.allocSentinel(u8, len, 0);
                defer a.free(src);
                _ = try f.readPositionalAll(io, src[0..len], 0);

                var tok = std.zig.Tokenizer.init(src);
                var prev2: ?std.zig.Token = null;
                var prev1: ?std.zig.Token = null;
                while (true) {
                    const t = tok.next();
                    if (t.tag == .eof) break;
                    if (t.tag == .string_literal) {
                        if (prev2) |p2| if (prev1) |p1| {
                            const p2s = src[p2.loc.start..p2.loc.end];
                            const slice = src[t.loc.start..t.loc.end];
                            if (p2.tag == .builtin and std.mem.eql(u8, p2s, "@import") and p1.tag == .l_paren and slice.len >= 2) {
                                const imp = slice[1 .. slice.len - 1];
                                const ok_named = std.mem.eql(u8, imp, "std") or
                                    std.mem.eql(u8, imp, "builtin") or
                                    std.mem.eql(u8, imp, "build_info") or
                                    std.mem.eql(u8, imp, "burnish_client") or
                                    std.mem.eql(u8, imp, "http_gateway") or
                                    std.mem.eql(u8, imp, "heap_tune");
                                const ok_local = std.mem.endsWith(u8, imp, ".zig") and
                                    !std.mem.startsWith(u8, imp, "..") and
                                    std.mem.indexOf(u8, imp, "../") == null and
                                    !std.mem.startsWith(u8, imp, "/");
                                if (!ok_named and !ok_local) {
                                    std.debug.print("Forbidden import `{s}` in src/http_gateway/{s}\n", .{ imp, rel });
                                    return error.ForbiddenGatewayDependency;
                                }
                            }
                        };
                    }
                    prev2 = prev1;
                    prev1 = t;
                }
                checked += 1;
            },
            else => {},
        }
    }
    return checked;
}

test "architecture guard: src/http_gateway remains strictly isolated from src/core and src/product" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    var gw_dir = try std.Io.Dir.cwd().openDir(io, "src/http_gateway", .{ .iterate = true });
    defer gw_dir.close(io);
    const checked = try scanGatewayTreeForForbiddenImports(a, io, gw_dir, "");
    try std.testing.expect(checked >= 7);
}

test "architecture guard: src/c_client depends strictly on std and burnish_client (no http_gateway, core, or product)" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    var dir = try std.Io.Dir.cwd().openDir(io, "src/c_client", .{ .iterate = true });
    defer dir.close(io);
    var it = dir.iterate();
    var checked: usize = 0;
    while (try it.next(io)) |entry| {
        if (entry.kind != .file or !std.mem.endsWith(u8, entry.name, ".zig")) continue;
        const f = try dir.openFile(io, entry.name, .{ .mode = .read_only });
        defer f.close(io);
        const len: usize = @intCast((try f.stat(io)).size);
        const src = try a.allocSentinel(u8, len, 0);
        defer a.free(src);
        _ = try f.readPositionalAll(io, src[0..len], 0);

        var tok = std.zig.Tokenizer.init(src);
        var prev2: ?std.zig.Token = null;
        var prev1: ?std.zig.Token = null;
        while (true) {
            const t = tok.next();
            if (t.tag == .eof) break;
            if (t.tag == .string_literal) {
                if (prev2) |p2| if (prev1) |p1| {
                    const p2s = src[p2.loc.start..p2.loc.end];
                    const slice = src[t.loc.start..t.loc.end];
                    if (p2.tag == .builtin and std.mem.eql(u8, p2s, "@import") and p1.tag == .l_paren and slice.len >= 2) {
                        const imp = slice[1 .. slice.len - 1];
                        const ok_named = std.mem.eql(u8, imp, "std") or
                            std.mem.eql(u8, imp, "builtin") or
                            std.mem.eql(u8, imp, "burnish_client");
                        const ok_local = std.mem.endsWith(u8, imp, ".zig") and
                            !std.mem.startsWith(u8, imp, "..") and
                            std.mem.indexOf(u8, imp, "../") == null and
                            !std.mem.startsWith(u8, imp, "/");
                        if (!ok_named and !ok_local) {
                            std.debug.print("Forbidden import `{s}` in src/c_client/{s}\n", .{ imp, entry.name });
                            return error.ForbiddenCClientDependency;
                        }
                    }
                };
            }
            prev2 = prev1;
            prev1 = t;
        }
        checked += 1;
    }
    try std.testing.expect(checked >= 1);
}

test "architecture guard: LatencyHistogram stays inline 144B monotonic under contention and ObservationContext stays 41B wire-exact" {
    const histogram_mod = @import("../runtime/observation/histogram.zig");
    const obs_ctx = @import("../runtime/observation/context.zig");

    try std.testing.expectEqual(@as(usize, 144), @sizeOf(histogram_mod.LatencyHistogram));
    try std.testing.expectEqual(@as(usize, 41), obs_ctx.Context.encoded_bytes);

    var hist = histogram_mod.LatencyHistogram{};
    const Worker = struct {
        fn writer(h: *histogram_mod.LatencyHistogram) void {
            for (0..4000) |i| {
                h.recordNs(@as(u64, @intCast((i * 37_000) % (15 * std.time.ns_per_s))));
            }
        }
    };
    var t1 = try std.Thread.spawn(.{}, Worker.writer, .{&hist});
    var t2 = try std.Thread.spawn(.{}, Worker.writer, .{&hist});
    for (0..500) |_| {
        const snap = hist.snapshot();
        for (1..histogram_mod.bucket_count + 1) |idx| {
            try std.testing.expect(snap.cumulative[idx] >= snap.cumulative[idx - 1]);
        }
        try std.testing.expectEqual(snap.cumulative[histogram_mod.bucket_count], snap.count());
    }
    t1.join();
    t2.join();
    try std.testing.expectEqual(@as(u64, 8000), hist.snapshot().count());
}

test "architecture guard: BRBODY02 block header stays fixed 64B and preserves identical BodyRef offsets across plaintext and AEAD" {
    const cipher_mod = @import("storage/at_rest_cipher.zig");

    try std.testing.expectEqual(@as(usize, 64), body_store.block_header_bytes);
    try std.testing.expectEqualStrings("BRBODY02", body_store.block_magic);

    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp_plain = std.testing.tmpDir(.{});
    defer tmp_plain.cleanup();
    var tmp_enc = std.testing.tmpDir(.{});
    defer tmp_enc.cleanup();

    var dek: [32]u8 = undefined;
    try io.randomSecure(&dek);
    defer std.crypto.secureZero(u8, &dek);

    var bs_plain = try body_store.BodyStore.open(a, io, tmp_plain.dir, 64 * 1024);
    defer bs_plain.deinit();
    var bs_enc = try body_store.BodyStore.openWithCipher(a, io, tmp_enc.dir, 64 * 1024, .{
        .primary = .{
            .algorithm = .xchacha20_poly1305,
            .key_id = 1,
            .dek = dek,
        },
    });
    defer bs_enc.deinit();

    const doc1 = "first-document-payload-for-body-offset-invariance-check-0123456789";
    const doc2 = "second-document-payload-for-body-offset-invariance-check-abcdef";

    const r1_p = try bs_plain.append(doc1);
    try bs_plain.flush();
    const r2_p = try bs_plain.append(doc2);
    try bs_plain.flush();

    const r1_e = try bs_enc.append(doc1);
    try bs_enc.flush();
    const r2_e = try bs_enc.append(doc2);
    try bs_enc.flush();

    // `BodyRef` part/offset/len MUST be 100% identical between plaintext and AEAD at-rest!
    try std.testing.expectEqual(r1_p, r1_e);
    try std.testing.expectEqual(r2_p, r2_e);
    _ = cipher_mod;
}

test "architecture guard: Anchor stays 113B, default_ttl_ms roundtrips BRSCHM02, and cluster_lifecycle has zero sleep" {
    const entities_mod = @import("read/entities.zig");
    try std.testing.expectEqual(@as(usize, 113), entities_mod.Anchor.encoded_bytes);

    const a = std.testing.allocator;
    const io = std.testing.io;
    const env = try envs.Environment.create(a, io, null);
    defer env.destroy() catch unreachable;

    var ms = core_schema.Schema.init(a);
    defer ms.deinit();
    _ = try ms.addField(.{ .name = "title", .type = .text, .stored = true });

    const sch0 = try Schema.create(env, "ephemeral", &ms, &.{});
    defer sch0.release();
    const sch0_opt = try Schema.createWithOptions(env, "ephemeral", &ms, &.{}, .{ .default_ttl_ms = 0 });
    defer sch0_opt.release();
    const sch_ttl = try Schema.createWithOptions(env, "ephemeral", &ms, &.{}, .{ .default_ttl_ms = 60_000 });
    defer sch_ttl.release();

    try std.testing.expectEqualSlices(u8, &sch0.fingerprint, &sch0_opt.fingerprint);
    try std.testing.expect(!std.mem.eql(u8, &sch0.fingerprint, &sch_ttl.fingerprint));

    const encoded = try schema_def.Definition.encodeSingleSchema(a, sch_ttl);
    defer a.free(encoded);
    const decoded = try schema_def.Definition.decodeSingleSchema(env, encoded, &.{});
    defer decoded.release();
    try std.testing.expectEqual(@as(u64, 60_000), decoded.default_ttl_ms);
    try std.testing.expectEqualSlices(u8, &sch_ttl.fingerprint, &decoded.fingerprint);

    const raw = try std.Io.Dir.cwd().readFileAllocOptions(io, "src/product/cluster/cluster_lifecycle.zig", a, .limited(2 * 1024 * 1024), .of(u8), 0);
    defer a.free(raw);
    var tok = std.zig.Tokenizer.init(raw);
    while (true) {
        const t = tok.next();
        if (t.tag == .eof) break;
        if (t.tag == .identifier) {
            const s = raw[t.loc.start..t.loc.end];
            if (std.mem.eql(u8, s, "sleep") or std.mem.eql(u8, s, "nanosleep")) {
                return error.ForbiddenSleepInLifecycle;
            }
        }
    }
}

fn scanMitTreeForPolyFormImports(a: std.mem.Allocator, io: std.Io, dir: std.Io.Dir, prefix: []const u8) !usize {
    var it = dir.iterate();
    var checked: usize = 0;
    while (try it.next(io)) |entry| {
        const rel = if (prefix.len == 0)
            try a.dupe(u8, entry.name)
        else
            try std.fmt.allocPrint(a, "{s}/{s}", .{ prefix, entry.name });
        defer a.free(rel);
        switch (entry.kind) {
            .directory => {
                var sub = try dir.openDir(io, entry.name, .{ .iterate = true });
                defer sub.close(io);
                checked += try scanMitTreeForPolyFormImports(a, io, sub, rel);
            },
            .file => {
                if (!std.mem.endsWith(u8, entry.name, ".zig")) continue;
                const f = try dir.openFile(io, entry.name, .{ .mode = .read_only });
                defer f.close(io);
                const len = std.math.cast(usize, try f.length(io)) orelse return error.FileTooLarge;
                const src = try a.allocSentinel(u8, len, 0);
                defer a.free(src);
                _ = try f.readPositionalAll(io, src[0..len], 0);

                var tok = std.zig.Tokenizer.init(src);
                var prev2: ?std.zig.Token = null;
                var prev1: ?std.zig.Token = null;
                while (true) {
                    const t = tok.next();
                    if (t.tag == .eof) break;
                    if (t.tag == .string_literal) {
                        if (prev2) |p2| if (prev1) |p1| {
                            const p2s = src[p2.loc.start..p2.loc.end];
                            const slice = src[t.loc.start..t.loc.end];
                            if (p2.tag == .builtin and std.mem.eql(u8, p2s, "@import") and p1.tag == .l_paren and slice.len >= 2) {
                                const imp = slice[1 .. slice.len - 1];
                                const forbidden =
                                    std.mem.eql(u8, imp, "burnish_product") or
                                    std.mem.eql(u8, imp, "http_gateway") or
                                    std.mem.startsWith(u8, imp, "product/") or
                                    std.mem.indexOf(u8, imp, "/product/") != null or
                                    std.mem.endsWith(u8, imp, "/product") or
                                    std.mem.startsWith(u8, imp, "cli/") or
                                    std.mem.indexOf(u8, imp, "/cli/") != null or
                                    std.mem.endsWith(u8, imp, "/cli") or
                                    std.mem.startsWith(u8, imp, "http_gateway/") or
                                    std.mem.indexOf(u8, imp, "/http_gateway/") != null;
                                if (forbidden) {
                                    std.debug.print("MIT -> PolyForm-Shield-1.0.0 reverse import `{s}` in {s}\n", .{ imp, rel });
                                    return error.ForbiddenLicenseBoundaryCrossing;
                                }
                            }
                        };
                    }
                    prev2 = prev1;
                    prev1 = t;
                }
                checked += 1;
            },
            else => {},
        }
    }
    return checked;
}

test "architecture guard: MIT layers never import PolyForm-Shield-1.0.0 server layers (product/cli/http_gateway)" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const mit_dirs = [_][]const u8{
        "src/runtime",
        "src/protocol",
        "src/net",
        "src/sdk",
        "src/c_client",
    };
    var total: usize = 0;
    for (mit_dirs) |dir_path| {
        var d = try std.Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true });
        defer d.close(io);
        total += try scanMitTreeForPolyFormImports(a, io, d, dir_path);
    }
    // Also check root MIT entrypoint (`src/client.zig`)
    for ([_][]const u8{"src/client.zig"}) |file_path| {
        const src = try std.Io.Dir.cwd().readFileAllocOptions(io, file_path, a, .limited(2 * 1024 * 1024), .of(u8), 0);
        defer a.free(src);
        var tok = std.zig.Tokenizer.init(src);
        var prev2: ?std.zig.Token = null;
        var prev1: ?std.zig.Token = null;
        while (true) {
            const t = tok.next();
            if (t.tag == .eof) break;
            if (t.tag == .string_literal) {
                if (prev2) |p2| if (prev1) |p1| {
                    const p2s = src[p2.loc.start..p2.loc.end];
                    const slice = src[t.loc.start..t.loc.end];
                    if (p2.tag == .builtin and std.mem.eql(u8, p2s, "@import") and p1.tag == .l_paren and slice.len >= 2) {
                        const imp = slice[1 .. slice.len - 1];
                        if (std.mem.indexOf(u8, imp, "product/") != null or
                            std.mem.indexOf(u8, imp, "cli/") != null or
                            std.mem.indexOf(u8, imp, "http_gateway/") != null)
                        {
                            std.debug.print("MIT -> PolyForm-Shield-1.0.0 reverse import `{s}` in {s}\n", .{ imp, file_path });
                            return error.ForbiddenLicenseBoundaryCrossing;
                        }
                    }
                };
            }
            prev2 = prev1;
            prev1 = t;
        }
        total += 1;
    }
    try std.testing.expect(total >= 50);
}



