//! Physical Shard Range Split (`1 -> 2`) and Merge (`2 -> 1`) Engine.
//!
//! Single Responsibility (`ARCH-MULTIRAFT §3` / `[SPLIT-2]`):
//! - Operates purely on self-contained `BRSHDW02` shard snapshot bundles
//!   (canonical `BRSCHM01` schema + `BRSHDSB1` `ShardState`/`BodyStore` +
//!   `BRSHDREV` live incoming reverse edges), independent of whether source
//!   shards are local or remote.
//! - **Split (`[A..B]` -> `[A..M]` + `[M+1..B]`)**:
//!   - Partitions live entities strictly by `entityKeyHash(kind, key)`.
//!   - Repacks canonical `BREBDY01` bodies into fresh child `BodyStore`s.
//!   - Replicates active `RequestKey` idempotency records into both children so
//!     client retries and `lookup_request` remain exact across the split.
//!   - Partitions live incoming reverse edges (including dangling-target edges
//!     and newly cross-shard self-kind references) strictly by `target_key` hash,
//!     excluding edges whose source and target remain on the same child.
//!   - Resets child `applied_index = 0` / `applied_term = 0` for the fresh child
//!     Shard-Raft log while preserving `last_hlc >= parent_closed_ts`.
//! - **Merge (`[A..M]` + `[M+1..B]` -> `[A..B]`)**:
//!   - Enforces strict range adjacency (`left_last + 1 == right_first`) and
//!     identical `BRSCHM01` schema bytes.
//!   - Unions disjoint live entities and canonical `BodyStore` bodies.
//!   - Unions and deduplicates `RequestKey` idempotency records in deterministic
//!     `(hlc_ts, shard_index, req_id)` order, retaining the newest `max_idempotency`.
//!   - Unions live incoming reverse edges while dropping formerly cross-shard
//!     self-kind edges whose source is now local to the merged shard.
const std = @import("std");
const A = std.mem.Allocator;
const codec = @import("../codec.zig");
const hlc = @import("../journal/hlc.zig");
const ids = @import("../source/identity.zig");
const BodyRef = @import("../shard/body_store.zig").BodyRef;
const shard_state = @import("../shard/shard_state.zig");
const ShardState = shard_state.ShardState;
const shard_engine = @import("../shard/shard_engine.zig");
const ShardEngine = shard_engine.ShardEngine;
const StagedPartSpec = shard_engine.StagedPartSpec;
const IncomingReverseEdge = @import("../shard/shard_indexer.zig").IncomingReverseEdge;
const shard_codec = @import("shard_codec.zig");

pub const SplitConfig = struct {
    kind: []const u8,
    source_shard_id: u64,
    source_range_first: u64,
    source_range_last: u64,
    split_key: u64,
    left_shard_id: u64,
    right_shard_id: u64,
    body_part_bytes: u64 = 64 * 1024 * 1024,
    /// Optional explicit HLC watermark floor (`>= source.state.last_hlc`).
    closed_hlc: hlc.Timestamp = 0,
    cipher_handle: ?*@import("../storage/at_rest_cipher.zig").CipherHandle = null,
};

pub const MergeConfig = struct {
    kind: []const u8,
    left_shard_id: u64,
    left_range_first: u64,
    left_range_last: u64,
    right_shard_id: u64,
    right_range_first: u64,
    right_range_last: u64,
    target_shard_id: u64,
    body_part_bytes: u64 = 64 * 1024 * 1024,
    /// Optional explicit HLC watermark floor (`>= max(left.last_hlc, right.last_hlc)`).
    closed_hlc: hlc.Timestamp = 0,
    cipher_handle: ?*@import("../storage/at_rest_cipher.zig").CipherHandle = null,
};

pub const StagedSplitResult = struct {
    left_parts: []StagedPartSpec,
    right_parts: []StagedPartSpec,
    left_live_count: u64,
    right_live_count: u64,
    left_total_entities: u64,
    right_total_entities: u64,
    left_reverse_edges: u64,
    right_reverse_edges: u64,
    inherited_hlc: hlc.Timestamp,

    pub fn deinit(self: *StagedSplitResult, a: A) void {
        if (self.left_parts.len != 0) a.free(self.left_parts);
        if (self.right_parts.len != 0) a.free(self.right_parts);
        self.* = undefined;
    }
};

pub const StagedMergeResult = struct {
    target_parts: []StagedPartSpec,
    live_count: u64,
    total_entities: u64,
    reverse_edges: u64,
    inherited_hlc: hlc.Timestamp,

    pub fn deinit(self: *StagedMergeResult, a: A) void {
        if (self.target_parts.len != 0) a.free(self.target_parts);
        self.* = undefined;
    }
};

/// Canonical 64-bit big-endian routing hash matching `MetaState.lookupShard`.
pub fn entityKeyHash(kind: []const u8, key: []const u8) !u64 {
    const digest = try ids.entityDigest(.{ .kind = kind, .key = key });
    return std.mem.readInt(u64, digest[0..8], .big);
}

fn verifySchemaKind(schema_bytes: []const u8, expected_kind: []const u8) !void {
    const magic = @import("schema_def.zig").single_schema_magic;
    if (schema_bytes.len < magic.len or !std.mem.eql(u8, schema_bytes[0..magic.len], magic)) {
        return error.InvalidSchemaDefinition;
    }
    var r = codec.Reader{ .bytes = schema_bytes[magic.len..] };
    const schema_kind = try r.blob();
    if (!std.mem.eql(u8, schema_kind, expected_kind)) return error.WrongEntityKind;
}

fn appendIdempotencyDirect(dst: *ShardState, req_id: []const u8, rec: shard_state.IdempotencyRecord) !void {
    if (dst.idempotency.contains(req_id)) return;
    const id_copy = try dst.allocator.dupe(u8, req_id);
    errdefer dst.allocator.free(id_copy);
    try dst.idempotency.put(dst.allocator, id_copy, rec);
    errdefer _ = dst.idempotency.remove(id_copy);
    try dst.idempotency_order.append(dst.allocator, id_copy);
}

fn copyEntityInto(
    a: A,
    src_eng: *ShardEngine,
    dst_eng: *ShardEngine,
    key: []const u8,
    ent: shard_state.EntityMeta,
) !void {
    if (!ent.alive) return;
    if (dst_eng.state.entities.contains(key)) return error.DuplicateEntity;
    if (ent.body_ref.isEmpty()) return error.CorruptShardCheckpoint;
    const raw = try src_eng.bodies.read(a, ent.body_ref);
    defer a.free(raw);
    const new_ref = try dst_eng.bodies.append(raw);
    if (ent.expires_at_ms > 0) {
        try dst_eng.state.ensureTtlCapacity(1);
    }
    const key_copy = try dst_eng.state.allocator.dupe(u8, key);
    errdefer dst_eng.state.allocator.free(key_copy);
    try dst_eng.state.entities.put(dst_eng.state.allocator, key_copy, .{
        .incarnation = ent.incarnation,
        .revision = ent.revision,
        .alive = true,
        .body_ref = new_ref,
        .ref_count = ent.ref_count,
        .expires_at_ms = ent.expires_at_ms,
        .updated_hlc = ent.updated_hlc,
        .updated_index = 0,
    });
    if (ent.expires_at_ms > 0) {
        dst_eng.state.recordTtlDeadlineAssumeCapacity(key_copy, true, ent.expires_at_ms);
    }
    dst_eng.state.live_count += 1;
}

const BufferedStageSink = struct {
    io: std.Io,
    file: std.Io.File,
    pos: u64 = 0,
    buf: [64 * 1024]u8 = undefined,
    buf_len: usize = 0,

    fn flush(self: *@This()) !void {
        if (self.buf_len == 0) return;
        try self.file.writePositionalAll(self.io, self.buf[0..self.buf_len], self.pos);
        self.pos += self.buf_len;
        self.buf_len = 0;
    }

    pub fn writeAll(self: *@This(), bytes: []const u8) !void {
        if (bytes.len == 0) return;
        var rem = bytes;
        if (self.buf_len > 0) {
            const take = @min(self.buf.len - self.buf_len, rem.len);
            @memcpy(self.buf[self.buf_len .. self.buf_len + take], rem[0..take]);
            self.buf_len += take;
            rem = rem[take..];
            if (self.buf_len == self.buf.len) try self.flush();
        }
        while (rem.len >= self.buf.len) {
            try self.file.writePositionalAll(self.io, rem[0..self.buf.len], self.pos);
            self.pos += self.buf.len;
            rem = rem[self.buf.len..];
        }
        if (rem.len > 0) {
            @memcpy(self.buf[0..rem.len], rem);
            self.buf_len = rem.len;
        }
    }
};

fn readStageFileAlloc(a: A, stage_io: std.Io, dir: std.Io.Dir, name: []const u8) ![]u8 {
    const f = try dir.openFile(stage_io, name, .{ .mode = .read_only });
    defer f.close(stage_io);
    const sz = (try f.stat(stage_io)).size;
    if (sz == 0) return a.alloc(u8, 0);
    if (sz > 128 * 1024 * 1024) return error.CorruptShardCheckpoint;
    const buf = try a.alloc(u8, @intCast(sz));
    errdefer {
        std.crypto.secureZero(u8, buf);
        a.free(buf);
    }
    if (try f.readPositionalAll(stage_io, buf, 0) != buf.len) return error.CorruptShardCheckpoint;
    return buf;
}

fn writeStageFile(stage_io: std.Io, dir: std.Io.Dir, name: []const u8, bytes: []const u8) !void {
    const f = try dir.createFile(stage_io, name, .{ .read = true, .truncate = true });
    defer f.close(stage_io);
    if (bytes.len != 0) try f.writePositionalAll(stage_io, bytes, 0);
}

fn finalizeStagedChildDir(
    a: A,
    stage_io: std.Io,
    child_dir: std.Io.Dir,
    child_eng: *ShardEngine,
    shard_id: u64,
    schema_bytes: []const u8,
    rev_edges: []const IncomingReverseEdge,
) ![]StagedPartSpec {
    try child_eng.bodies.flush();

    try writeStageFile(stage_io, child_dir, "schema.bin", schema_bytes);
    {
        const sf = try child_dir.createFile(stage_io, "state.ckpt", .{ .read = true, .truncate = true });
        defer sf.close(stage_io);
        var sink = BufferedStageSink{ .io = stage_io, .file = sf };
        defer std.crypto.secureZero(u8, &sink.buf);
        try child_eng.state.writeCheckpointStream(a, &sink, .{});
        try sink.flush();
    }
    const rev_buf = try shard_codec.encodeReverseBatch(a, shard_id, rev_edges);
    defer rev_buf.release();
    try writeStageFile(stage_io, child_dir, "reverse.bin", rev_buf.bytes());

    var part_set: std.AutoHashMapUnmanaged(u32, void) = .empty;
    defer part_set.deinit(a);
    var eit = child_eng.state.entities.valueIterator();
    while (eit.next()) |e| {
        if (e.alive and e.body_ref.part_id != 0) {
            try part_set.put(a, e.body_ref.part_id, {});
        }
    }
    var pids: std.ArrayList(u32) = .empty;
    defer pids.deinit(a);
    try pids.ensureTotalCapacity(a, part_set.count());
    var pit = part_set.keyIterator();
    while (pit.next()) |p| pids.appendAssumeCapacity(p.*);
    std.mem.sort(u32, pids.items, {}, std.sort.asc(u32));

    const parts = try a.alloc(StagedPartSpec, pids.items.len);
    errdefer a.free(parts);
    for (pids.items, parts) |pid, *sp| {
        const disk_bytes = child_eng.bodies.partDiskBytes(pid);
        if (disk_bytes == 0) return error.CorruptBodyBlock;
        sp.* = .{ .pid = pid, .total_bytes = disk_bytes };
    }
    return parts;
}

fn validateSplitConfig(cfg: SplitConfig) !void {
    if (cfg.kind.len == 0 or cfg.body_part_bytes == 0) return error.InvalidLayoutRequest;
    if (cfg.source_shard_id == 0 or cfg.left_shard_id == 0 or cfg.right_shard_id == 0) return error.InvalidLayoutRequest;
    if (cfg.left_shard_id == cfg.right_shard_id or
        cfg.left_shard_id == cfg.source_shard_id or
        cfg.right_shard_id == cfg.source_shard_id) return error.InvalidLayoutRequest;
    if (cfg.source_range_first > cfg.split_key or cfg.split_key >= cfg.source_range_last) return error.InvalidLayoutRequest;
}

fn validateMergeConfig(cfg: MergeConfig) !void {
    if (cfg.kind.len == 0 or cfg.body_part_bytes == 0) return error.InvalidLayoutRequest;
    if (cfg.left_shard_id == 0 or cfg.right_shard_id == 0 or cfg.target_shard_id == 0) return error.InvalidLayoutRequest;
    if (cfg.left_shard_id == cfg.right_shard_id or
        cfg.target_shard_id == cfg.left_shard_id or
        cfg.target_shard_id == cfg.right_shard_id) return error.InvalidLayoutRequest;
    if (cfg.left_range_first > cfg.left_range_last or cfg.right_range_first > cfg.right_range_last) return error.InvalidLayoutRequest;
    if (cfg.left_range_last == std.math.maxInt(u64) or cfg.left_range_last + 1 != cfg.right_range_first) return error.InvalidLayoutRequest;
}

fn splitEngines(
    a: A,
    src_eng: *ShardEngine,
    src_rev_edges: []const IncomingReverseEdge,
    left_eng: *ShardEngine,
    right_eng: *ShardEngine,
    cfg: SplitConfig,
    left_rev: *std.ArrayList(IncomingReverseEdge),
    right_rev: *std.ArrayList(IncomingReverseEdge),
) !hlc.Timestamp {
    const inherited_hlc = @max(@max(src_eng.state.last_hlc, src_eng.closed_ts), cfg.closed_hlc);

    left_eng.state.applied_index = 0;
    left_eng.state.applied_term = 0;
    left_eng.state.last_hlc = inherited_hlc;
    left_eng.closed_ts = inherited_hlc;
    left_eng.state.max_idempotency = src_eng.state.max_idempotency;

    right_eng.state.applied_index = 0;
    right_eng.state.applied_term = 0;
    right_eng.state.last_hlc = inherited_hlc;
    right_eng.closed_ts = inherited_hlc;
    right_eng.state.max_idempotency = src_eng.state.max_idempotency;

    // 1. Partition live entities strictly by `entityKeyHash(kind, key)` (1 body in RAM at a time).
    var eit = src_eng.state.entities.iterator();
    while (eit.next()) |kv| {
        const key = kv.key_ptr.*;
        const ent = kv.value_ptr.*;
        const h = try entityKeyHash(cfg.kind, key);
        if (h < cfg.source_range_first or h > cfg.source_range_last) return error.EntityOutsideShardRange;
        const dst = if (h <= cfg.split_key) left_eng else right_eng;
        try copyEntityInto(a, src_eng, dst, key, ent);
    }
    if (left_eng.state.live_count + right_eng.state.live_count != src_eng.state.live_count) {
        return error.CorruptShardCheckpoint;
    }

    // 2. Replicate active `RequestKey` idempotency records in exact ring order into BOTH children.
    const active_idem = src_eng.state.idempotency_order.items[src_eng.state.idempotency_head..];
    try left_eng.state.idempotency.ensureTotalCapacity(a, @intCast(active_idem.len));
    try left_eng.state.idempotency_order.ensureTotalCapacity(a, active_idem.len);
    try right_eng.state.idempotency.ensureTotalCapacity(a, @intCast(active_idem.len));
    try right_eng.state.idempotency_order.ensureTotalCapacity(a, active_idem.len);
    for (active_idem) |req_id| {
        const rec = src_eng.state.idempotency.get(req_id) orelse return error.CorruptShardCheckpoint;
        try appendIdempotencyDirect(&left_eng.state, req_id, rec);
        try appendIdempotencyDirect(&right_eng.state, req_id, rec);
    }

    // 2b. Replicate durable reverse-purge floors into BOTH split children so delayed
    //     pre-resync `BRSHDREV` batches cannot resurrect deleted edges after a `1 -> 2` split (`ZS-358`).
    for (src_eng.state.reverse_purge_floors.items) |f| {
        try left_eng.state.recordReversePurgeFloor(f.source_kind, f.range_first, f.range_last, f.before_hlc, f.before_index);
        try right_eng.state.recordReversePurgeFloor(f.source_kind, f.range_first, f.range_last, f.before_hlc, f.before_index);
    }

    // 3. Partition live incoming reverse edges by `entityKeyHash(kind, edge.target_key)`.
    const right_first = cfg.split_key + 1;
    for (src_rev_edges) |edge| {
        if (!edge.present or !edge.source_alive) continue;
        const th = try entityKeyHash(cfg.kind, edge.target_key);
        if (th < cfg.source_range_first or th > cfg.source_range_last) return error.EntityOutsideShardRange;
        const target_in_left = (th <= cfg.split_key);

        var out_edge = edge;
        if (std.mem.eql(u8, edge.source_kind, cfg.kind)) {
            const sh = try entityKeyHash(cfg.kind, edge.source_key);
            if (target_in_left and sh >= cfg.source_range_first and sh <= cfg.split_key) continue;
            if (!target_in_left and sh >= right_first and sh <= cfg.source_range_last) continue;
            if (sh >= cfg.source_range_first and sh <= cfg.source_range_last) {
                const src_ent = src_eng.state.entities.get(edge.source_key) orelse continue;
                if (!src_ent.alive) continue;
                if (!std.mem.eql(u8, &src_ent.incarnation, &edge.source_incarnation) or
                    !std.mem.eql(u8, &src_ent.revision, &edge.source_revision)) continue;
                out_edge.source_index = 0;
            }
        }
        if (target_in_left) {
            try left_rev.append(a, out_edge);
        } else {
            try right_rev.append(a, out_edge);
        }
    }
    return inherited_hlc;
}

fn mergeEngines(
    a: A,
    left_eng: *ShardEngine,
    left_rev_edges: []const IncomingReverseEdge,
    right_eng: *ShardEngine,
    right_rev_edges: []const IncomingReverseEdge,
    target_eng: *ShardEngine,
    cfg: MergeConfig,
    target_rev: *std.ArrayList(IncomingReverseEdge),
) !hlc.Timestamp {
    const inherited_hlc = @max(
        @max(@max(left_eng.state.last_hlc, left_eng.closed_ts), @max(right_eng.state.last_hlc, right_eng.closed_ts)),
        cfg.closed_hlc,
    );

    target_eng.state.applied_index = 0;
    target_eng.state.applied_term = 0;
    target_eng.state.last_hlc = inherited_hlc;
    target_eng.closed_ts = inherited_hlc;
    target_eng.state.max_idempotency = @max(left_eng.state.max_idempotency, right_eng.state.max_idempotency);

    // 1. Union strictly disjoint live entities from left and right shards (1 body in RAM at a time).
    {
        var lit = left_eng.state.entities.iterator();
        while (lit.next()) |kv| {
            const h = try entityKeyHash(cfg.kind, kv.key_ptr.*);
            if (h < cfg.left_range_first or h > cfg.left_range_last) return error.EntityOutsideShardRange;
            try copyEntityInto(a, left_eng, target_eng, kv.key_ptr.*, kv.value_ptr.*);
        }
        var rit = right_eng.state.entities.iterator();
        while (rit.next()) |kv| {
            const h = try entityKeyHash(cfg.kind, kv.key_ptr.*);
            if (h < cfg.right_range_first or h > cfg.right_range_last) return error.EntityOutsideShardRange;
            try copyEntityInto(a, right_eng, target_eng, kv.key_ptr.*, kv.value_ptr.*);
        }
    }
    if (target_eng.state.live_count != left_eng.state.live_count + right_eng.state.live_count) {
        return error.CorruptShardCheckpoint;
    }

    // 2. Union & deduplicate active `RequestKey` idempotency records deterministically.
    {
        var merged_idem: std.StringHashMapUnmanaged(shard_state.IdempotencyRecord) = .empty;
        defer merged_idem.deinit(a);

        for ([_]*const ShardState{ &left_eng.state, &right_eng.state }) |st| {
            const active = st.idempotency_order.items[st.idempotency_head..];
            for (active) |req_id| {
                const rec = st.idempotency.get(req_id) orelse return error.CorruptShardCheckpoint;
                const gop = try merged_idem.getOrPut(a, req_id);
                if (!gop.found_existing) {
                    gop.value_ptr.* = rec;
                } else {
                    const prev = gop.value_ptr.*;
                    if (rec.hlc_ts > prev.hlc_ts or (rec.hlc_ts == prev.hlc_ts and rec.shard_index > prev.shard_index)) {
                        gop.value_ptr.* = rec;
                    }
                }
            }
        }

        const IdemEntry = struct { req_id: []const u8, rec: shard_state.IdempotencyRecord };
        var entries: std.ArrayList(IdemEntry) = .empty;
        defer entries.deinit(a);
        try entries.ensureTotalCapacity(a, merged_idem.count());
        var iit = merged_idem.iterator();
        while (iit.next()) |kv| entries.appendAssumeCapacity(.{ .req_id = kv.key_ptr.*, .rec = kv.value_ptr.* });

        std.mem.sort(IdemEntry, entries.items, {}, struct {
            fn less(_: void, x: IdemEntry, y: IdemEntry) bool {
                if (x.rec.hlc_ts != y.rec.hlc_ts) return x.rec.hlc_ts < y.rec.hlc_ts;
                if (x.rec.shard_index != y.rec.shard_index) return x.rec.shard_index < y.rec.shard_index;
                return std.mem.order(u8, x.req_id, y.req_id) == .lt;
            }
        }.less);

        const cap = target_eng.state.max_idempotency;
        const keep_slice = if (entries.items.len > cap) entries.items[entries.items.len - cap ..] else entries.items;
        try target_eng.state.idempotency.ensureTotalCapacity(a, @intCast(keep_slice.len));
        try target_eng.state.idempotency_order.ensureTotalCapacity(a, keep_slice.len);
        for (keep_slice) |entry| {
            try appendIdempotencyDirect(&target_eng.state, entry.req_id, entry.rec);
        }
    }

    // 2b. Preserve durable reverse-purge floors present on BOTH halves using the
    //     conservative minimum `(before_hlc, before_index)` so stale pre-resync batches
    //     cannot resurrect deleted edges while one half's higher floor never drops an
    //     unshipped edge still destined for the other half (`ZS-387`).
    for (left_eng.state.reverse_purge_floors.items) |lf| {
        for (right_eng.state.reverse_purge_floors.items) |rf| {
            if (lf.range_first == rf.range_first and
                lf.range_last == rf.range_last and
                std.mem.eql(u8, lf.source_kind, rf.source_kind))
            {
                try target_eng.state.recordReversePurgeFloor(
                    lf.source_kind,
                    lf.range_first,
                    lf.range_last,
                    @min(lf.before_hlc, rf.before_hlc),
                    @min(lf.before_index, rf.before_index),
                );
                break;
            }
        }
    }

    // 3. Union live incoming reverse edges, dropping newly-local self-kind edges.
    const merged_first = cfg.left_range_first;
    const merged_last = cfg.right_range_last;
    const SideEdges = struct { edges: []const IncomingReverseEdge, first: u64, last: u64 };
    for ([_]SideEdges{
        .{ .edges = left_rev_edges, .first = cfg.left_range_first, .last = cfg.left_range_last },
        .{ .edges = right_rev_edges, .first = cfg.right_range_first, .last = cfg.right_range_last },
    }) |side| {
        for (side.edges) |edge| {
            if (!edge.present or !edge.source_alive) continue;
            const th = try entityKeyHash(cfg.kind, edge.target_key);
            if (th < side.first or th > side.last) return error.EntityOutsideShardRange;
            if (std.mem.eql(u8, edge.source_kind, cfg.kind)) {
                const sh = try entityKeyHash(cfg.kind, edge.source_key);
                if (sh >= merged_first and sh <= merged_last) continue;
            }
            try target_rev.append(a, edge);
        }
    }
    return inherited_hlc;
}

/// Disk-to-disk bounded-RAM shard split (`ZS-356`): consumes an isolated staged source dir
/// (`schema.bin`, `state.ckpt`, `reverse.bin`, `part-<pid>.stage` written via `stage_io`)
/// and materializes ready-to-stream `left_dir` and `right_dir` (`schema.bin`, `state.ckpt`,
/// `reverse.bin` via `stage_io` + encrypted `body-*.brb` via `raw_io`, `parts_are_body_store = true`)
/// with ZERO whole-bundle RAM buffer and ZERO plaintext on disk!
pub fn splitStagedDir(
    a: A,
    raw_io: std.Io,
    stage_io: std.Io,
    src_dir: std.Io.Dir,
    src_parts: []const StagedPartSpec,
    left_dir: std.Io.Dir,
    right_dir: std.Io.Dir,
    cfg: SplitConfig,
) !StagedSplitResult {
    try validateSplitConfig(cfg);

    const schema_bytes = try readStageFileAlloc(a, stage_io, src_dir, "schema.bin");
    defer {
        std.crypto.secureZero(u8, schema_bytes);
        a.free(schema_bytes);
    }
    try verifySchemaKind(schema_bytes, cfg.kind);

    const rev_bytes = try readStageFileAlloc(a, stage_io, src_dir, "reverse.bin");
    defer {
        std.crypto.secureZero(u8, rev_bytes);
        a.free(rev_bytes);
    }
    const src_rev_edges: []IncomingReverseEdge = blk_rev: {
        if (rev_bytes.len == 0) break :blk_rev &.{};
        const dec = try shard_codec.decodeReverseBatch(a, rev_bytes);
        if (dec.shard_id != cfg.source_shard_id) {
            a.free(dec.edges);
            return error.WrongShardCheckpoint;
        }
        break :blk_rev dec.edges;
    };
    defer if (src_rev_edges.len != 0) a.free(src_rev_edges);

    _ = try shard_engine.prepareStagedSnapshotDir(a, raw_io, stage_io, src_dir, cfg.source_shard_id, src_parts, cfg.cipher_handle, null, null);
    var src_eng = try ShardEngine.openWithCipherHandle(a, raw_io, src_dir, cfg.source_shard_id, cfg.body_part_bytes, cfg.cipher_handle);
    defer src_eng.deinit();

    var left_eng = try ShardEngine.openWithCipherHandle(a, raw_io, left_dir, cfg.left_shard_id, cfg.body_part_bytes, cfg.cipher_handle);
    defer left_eng.deinit();
    var right_eng = try ShardEngine.openWithCipherHandle(a, raw_io, right_dir, cfg.right_shard_id, cfg.body_part_bytes, cfg.cipher_handle);
    defer right_eng.deinit();

    var left_rev: std.ArrayList(IncomingReverseEdge) = .empty;
    defer left_rev.deinit(a);
    var right_rev: std.ArrayList(IncomingReverseEdge) = .empty;
    defer right_rev.deinit(a);

    const inherited_hlc = try splitEngines(a, &src_eng, src_rev_edges, &left_eng, &right_eng, cfg, &left_rev, &right_rev);

    const left_parts = try finalizeStagedChildDir(a, stage_io, left_dir, &left_eng, cfg.left_shard_id, schema_bytes, left_rev.items);
    errdefer if (left_parts.len != 0) a.free(left_parts);
    const right_parts = try finalizeStagedChildDir(a, stage_io, right_dir, &right_eng, cfg.right_shard_id, schema_bytes, right_rev.items);
    errdefer if (right_parts.len != 0) a.free(right_parts);

    return .{
        .left_parts = left_parts,
        .right_parts = right_parts,
        .left_live_count = left_eng.state.live_count,
        .right_live_count = right_eng.state.live_count,
        .left_total_entities = left_eng.state.entities.count(),
        .right_total_entities = right_eng.state.entities.count(),
        .left_reverse_edges = left_rev.items.len,
        .right_reverse_edges = right_rev.items.len,
        .inherited_hlc = inherited_hlc,
    };
}

/// Disk-to-disk bounded-RAM shard merge (`ZS-356`): consumes two adjacent isolated staged
/// source dirs and materializes ready-to-stream `target_dir` (`parts_are_body_store = true`)
/// with ZERO whole-bundle RAM buffer and ZERO plaintext on disk!
pub fn mergeStagedDirs(
    a: A,
    raw_io: std.Io,
    stage_io: std.Io,
    left_dir: std.Io.Dir,
    left_parts: []const StagedPartSpec,
    right_dir: std.Io.Dir,
    right_parts: []const StagedPartSpec,
    target_dir: std.Io.Dir,
    cfg: MergeConfig,
) !StagedMergeResult {
    try validateMergeConfig(cfg);

    const left_schema = try readStageFileAlloc(a, stage_io, left_dir, "schema.bin");
    defer {
        std.crypto.secureZero(u8, left_schema);
        a.free(left_schema);
    }
    const right_schema = try readStageFileAlloc(a, stage_io, right_dir, "schema.bin");
    defer {
        std.crypto.secureZero(u8, right_schema);
        a.free(right_schema);
    }
    try verifySchemaKind(left_schema, cfg.kind);
    try verifySchemaKind(right_schema, cfg.kind);
    if (!std.mem.eql(u8, left_schema, right_schema)) return error.SchemaChanged;

    const left_rev_bytes = try readStageFileAlloc(a, stage_io, left_dir, "reverse.bin");
    defer {
        std.crypto.secureZero(u8, left_rev_bytes);
        a.free(left_rev_bytes);
    }
    const left_rev_edges: []IncomingReverseEdge = blk_l: {
        if (left_rev_bytes.len == 0) break :blk_l &.{};
        const dec = try shard_codec.decodeReverseBatch(a, left_rev_bytes);
        if (dec.shard_id != cfg.left_shard_id) {
            a.free(dec.edges);
            return error.WrongShardCheckpoint;
        }
        break :blk_l dec.edges;
    };
    defer if (left_rev_edges.len != 0) a.free(left_rev_edges);

    const right_rev_bytes = try readStageFileAlloc(a, stage_io, right_dir, "reverse.bin");
    defer {
        std.crypto.secureZero(u8, right_rev_bytes);
        a.free(right_rev_bytes);
    }
    const right_rev_edges: []IncomingReverseEdge = blk_r: {
        if (right_rev_bytes.len == 0) break :blk_r &.{};
        const dec = try shard_codec.decodeReverseBatch(a, right_rev_bytes);
        if (dec.shard_id != cfg.right_shard_id) {
            a.free(dec.edges);
            return error.WrongShardCheckpoint;
        }
        break :blk_r dec.edges;
    };
    defer if (right_rev_edges.len != 0) a.free(right_rev_edges);

    _ = try shard_engine.prepareStagedSnapshotDir(a, raw_io, stage_io, left_dir, cfg.left_shard_id, left_parts, cfg.cipher_handle, null, null);
    _ = try shard_engine.prepareStagedSnapshotDir(a, raw_io, stage_io, right_dir, cfg.right_shard_id, right_parts, cfg.cipher_handle, null, null);

    var left_eng = try ShardEngine.openWithCipherHandle(a, raw_io, left_dir, cfg.left_shard_id, cfg.body_part_bytes, cfg.cipher_handle);
    defer left_eng.deinit();
    var right_eng = try ShardEngine.openWithCipherHandle(a, raw_io, right_dir, cfg.right_shard_id, cfg.body_part_bytes, cfg.cipher_handle);
    defer right_eng.deinit();
    var target_eng = try ShardEngine.openWithCipherHandle(a, raw_io, target_dir, cfg.target_shard_id, cfg.body_part_bytes, cfg.cipher_handle);
    defer target_eng.deinit();

    var target_rev: std.ArrayList(IncomingReverseEdge) = .empty;
    defer target_rev.deinit(a);

    const inherited_hlc = try mergeEngines(a, &left_eng, left_rev_edges, &right_eng, right_rev_edges, &target_eng, cfg, &target_rev);
    const target_parts = try finalizeStagedChildDir(a, stage_io, target_dir, &target_eng, cfg.target_shard_id, left_schema, target_rev.items);
    errdefer if (target_parts.len != 0) a.free(target_parts);

    return .{
        .target_parts = target_parts,
        .live_count = target_eng.state.live_count,
        .total_entities = target_eng.state.entities.count(),
        .reverse_edges = target_rev.items.len,
        .inherited_hlc = inherited_hlc,
    };
}

// ---------------------------------------------------------------------------
// Comprehensive Unit + Live ShardWorker / Distributed Query Parity Tests
// ---------------------------------------------------------------------------

const TestStage = struct {
    fn copyFile(a: A, io: std.Io, src_dir: std.Io.Dir, src_name: []const u8, dst_dir: std.Io.Dir, dst_name: []const u8) !void {
        const bytes = try readStageFileAlloc(a, io, src_dir, src_name);
        defer a.free(bytes);
        try writeStageFile(io, dst_dir, dst_name, bytes);
    }

    fn exportWorkerToStagedDir(a: A, io: std.Io, w: *@import("shard_worker.zig").ShardWorker, stage_dir: std.Io.Dir) ![]StagedPartSpec {
        w.lock.lockUncancelable(io);
        defer w.lock.unlock(io);
        if (w.lock_apply_failed) |ferr| return ferr;
        if (w.hasBufferedBulk()) {
            try w.flushBulkLocked();
        }
        try w.engine.bodies.flush();
        const schema_bytes = try @import("schema_def.zig").Definition.encodeSingleSchema(a, w.schema);
        defer a.free(schema_bytes);
        try writeStageFile(io, stage_dir, "schema.bin", schema_bytes);
        {
            const sf = try stage_dir.createFile(io, "state.ckpt", .{ .read = true, .truncate = true });
            defer sf.close(io);
            var sink = BufferedStageSink{ .io = io, .file = sf };
            try w.engine.state.writeCheckpointStream(a, &sink, .{});
            try sink.flush();
        }
        var live_rev = try w.indexer.exportLiveReverseEdges(a, &w.engine);
        defer live_rev.deinit();
        const rev_buf = try shard_codec.encodeReverseBatch(a, w.shard_id, live_rev.edges);
        defer rev_buf.release();
        try writeStageFile(io, stage_dir, "reverse.bin", rev_buf.bytes());

        var part_set: std.AutoHashMapUnmanaged(u32, void) = .empty;
        defer part_set.deinit(a);
        var eit = w.engine.state.entities.valueIterator();
        while (eit.next()) |e| {
            if (e.alive and e.body_ref.part_id != 0) try part_set.put(a, e.body_ref.part_id, {});
        }
        var pids: std.ArrayList(u32) = .empty;
        defer pids.deinit(a);
        try pids.ensureTotalCapacity(a, part_set.count());
        var pit = part_set.keyIterator();
        while (pit.next()) |p| pids.appendAssumeCapacity(p.*);
        std.mem.sort(u32, pids.items, {}, std.sort.asc(u32));

        const parts = try a.alloc(StagedPartSpec, pids.items.len);
        errdefer a.free(parts);
        for (pids.items, parts) |pid, *sp| {
            var bname_buf: [32]u8 = undefined;
            const bname = @import("../shard/body_store.zig").BodyStore.formatPartFileName(&bname_buf, pid);
            var sname_buf: [40]u8 = undefined;
            const sname = shard_engine.formatStagedPartFileName(&sname_buf, pid);
            try copyFile(a, io, w.dir, bname, stage_dir, sname);
            const disk_bytes = w.engine.bodies.partDiskBytes(pid);
            sp.* = .{ .pid = pid, .total_bytes = disk_bytes };
        }
        return parts;
    }

    fn copyChildDirToInputStage(a: A, io: std.Io, src_dir: std.Io.Dir, dst_dir: std.Io.Dir, parts: []const StagedPartSpec) !void {
        try copyFile(a, io, src_dir, "schema.bin", dst_dir, "schema.bin");
        try copyFile(a, io, src_dir, "state.ckpt", dst_dir, "state.ckpt");
        try copyFile(a, io, src_dir, "reverse.bin", dst_dir, "reverse.bin");
        for (parts) |ps| {
            var bname_buf: [32]u8 = undefined;
            const bname = @import("../shard/body_store.zig").BodyStore.formatPartFileName(&bname_buf, ps.pid);
            var sname_buf: [40]u8 = undefined;
            const sname = shard_engine.formatStagedPartFileName(&sname_buf, ps.pid);
            try copyFile(a, io, src_dir, bname, dst_dir, sname);
        }
    }

    fn mountChildFromStagedDir(
        a: A,
        io: std.Io,
        denv: *@import("../../runtime/environment.zig").Environment,
        nenv: *@import("../../runtime/environment.zig").Environment,
        stage_dir: std.Io.Dir,
        parts: []const StagedPartSpec,
        target_dir: std.Io.Dir,
        dom: [16]u8,
        sid: u64,
        rf: u64,
        rl: u64,
        bt: [16]u8,
        sch: *@import("../source/schema.zig").Schema,
        ll: @import("../native/lane.zig").Limits,
    ) !*@import("shard_worker.zig").ShardWorker {
        try copyChildDirToInputStage(a, io, stage_dir, target_dir, parts);
        const rev_bytes = try readStageFileAlloc(a, io, target_dir, "reverse.bin");
        defer a.free(rev_bytes);
        const rev = try shard_codec.decodeReverseBatch(a, rev_bytes);
        defer a.free(rev.edges);
        try std.testing.expectEqual(sid, rev.shard_id);

        const prep = try shard_engine.prepareStagedSnapshotDir(a, io, io, target_dir, sid, parts, null, null, null);
        try shard_codec.writeShardSchemaForIndexWithCipher(a, io, target_dir, prep.applied_index, sch, null);

        const ShardWorker = @import("shard_worker.zig").ShardWorker;
        const w = try ShardWorker.open(denv, nenv, target_dir, dom, sid, rf, rl, bt, sch, ll, 64 * 1024);
        errdefer w.destroy();
        try w.rebuildIndexFromBodyStoreWithReverse(rev.edges);
        _ = try w.saveCheckpointDiskWithFence(null);
        return w;
    }
};

test "shard_split splitStagedDir and mergeStagedDirs preserve entities, tombstones, RequestKeys, purge floors, cross-shard & self-kind relations, dangling targets, BM25/sparse/vector parity, and Warm Restart" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const envs = @import("../../runtime/environment.zig");
    const budget = @import("../../runtime/budget.zig");
    const model_schema = @import("wimble_kernel").model.schema;
    const source_schema = @import("../source/schema.zig");
    const LaneLimits = @import("../native/lane.zig").Limits;
    const ShardWorker = @import("shard_worker.zig").ShardWorker;
    const meta_state = @import("meta_state.zig");
    const hlc_snapshot = @import("../query/hlc_snapshot.zig");
    const hlc_query_types = @import("hlc_query_types.zig");
    const hlc_query = @import("hlc_query.zig");
    const wire = @import("../../protocol/client/root.zig");
    const rels_proto = @import("../../protocol/search/relations.zig");

    const max_u64 = std.math.maxInt(u64);
    const mid: u64 = 0x7fff_ffff_ffff_ffff;
    const domain: [16]u8 = @splat(0x52);
    const boot: [16]u8 = @splat(0x71);
    const lane_limits = LaneLimits{ .heap = 32 * 1024 * 1024, .disk = 64 * 1024 * 1024, .mapping = 64 * 1024 * 1024 };

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;
    const data_env = try budget.Budget.createEnvironment(root_env, 64 * 1024 * 1024);
    defer data_env.destroy() catch unreachable;
    const native_env = try budget.Budget.createEnvironment(root_env, 64 * 1024 * 1024);
    defer native_env.destroy() catch unreachable;

    // Article schema: text (BM25), sparse (IDF), vector (2D dense), self-reference `related_to -> article`.
    var art_raw = model_schema.Schema.init(a);
    defer art_raw.deinit();
    _ = try art_raw.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    _ = try art_raw.addField(.{
        .name = "sparse_w",
        .type = .vector,
        .vector_kind = .sparse,
        .sparse_modifier = .idf,
        .metric = .dot,
        .indexed = true,
        .stored = true,
    });
    _ = try art_raw.addField(.{
        .name = "vec",
        .type = .vector,
        .vector_kind = .dense,
        .dimensions = 2,
        .metric = .dot,
        .indexed = true,
        .stored = true,
    });
    const art_refs = [_]source_schema.Reference{
        .{ .name = "related_to", .target_kind = "article" },
    };
    const art_schema = try source_schema.Schema.create(native_env, "article", &art_raw, &art_refs);
    defer art_schema.release();

    // Comment schema: references `on_article -> article` (simulates cross-shard incoming edges).
    var com_raw = model_schema.Schema.init(a);
    defer com_raw.deinit();
    _ = try com_raw.addField(.{ .name = "body", .type = .text, .indexed = true, .stored = true });
    const com_refs = [_]source_schema.Reference{
        .{ .name = "on_article", .target_kind = "article" },
    };
    const com_schema = try source_schema.Schema.create(native_env, "comment", &com_raw, &com_refs);
    defer com_schema.release();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var scratch_dir = try tmp.dir.createDirPathOpen(io, "scratch", .{});
    defer scratch_dir.close(io);

    // Helper: encode wire SDK mutation via real JSON -> `prepareSdkMutation`.
    const prepareJsonPut = struct {
        fn build(
            alloc: A,
            sch: *source_schema.Schema,
            dom: [16]u8,
            key: []const u8,
            req_id: []const u8,
            json_str: []const u8,
        ) !struct { item: shard_state.MutationItem, body_owned: []u8 } {
            const lim = wire.values.Limits{ .nodes = json_str.len + 16, .depth = 16 };
            var jdoc = try wire.json.Document.parse(alloc, json_str, lim);
            defer jdoc.deinit();
            var body_w = wire.bytes.Writer{};
            try wire.values.write(alloc, &body_w, &jdoc.value, lim);
            const body_wire = try alloc.alloc(u8, body_w.offset);
            defer alloc.free(body_wire);
            var bw2 = wire.bytes.Writer{ .bytes = body_wire };
            try wire.values.write(alloc, &bw2, &jdoc.value, lim);

            const m = wire.methods.Mutation{
                .header = .{ .domain = dom, .operation = .put, .key = .{ .kind = sch.kind, .key = key } },
                .body = body_wire,
            };
            var mw = wire.bytes.Writer{};
            try wire.methods.writeMutation(&mw, m);
            const mut_wire = try alloc.alloc(u8, mw.offset);
            defer alloc.free(mut_wire);
            var mw2 = wire.bytes.Writer{ .bytes = mut_wire };
            try wire.methods.writeMutation(&mw2, m);
            const r = try shard_codec.prepareSdkMutation(alloc, sch, dom, req_id, mut_wire, 1 << 20);
            var item = r.item;
            item.key = key; // `prepareSdkMutation` borrows key from `mut_wire`
            return .{ .item = item, .body_owned = r.body_owned };
        }
    }.build;

    // Pick deterministic keys landing strictly on left (`<= mid`) and right (`> mid`).
    var left_keys: std.ArrayList([]u8) = .empty;
    defer {
        for (left_keys.items) |k| a.free(k);
        left_keys.deinit(a);
    }
    var right_keys: std.ArrayList([]u8) = .empty;
    defer {
        for (right_keys.items) |k| a.free(k);
        right_keys.deinit(a);
    }
    var probe_i: usize = 0;
    while (left_keys.items.len < 14 or right_keys.items.len < 14) : (probe_i += 1) {
        const k = try std.fmt.allocPrint(a, "art-{d}", .{probe_i});
        const h = try entityKeyHash("article", k);
        if (h <= mid and left_keys.items.len < 14) {
            try left_keys.append(a, k);
        } else if (h > mid and right_keys.items.len < 14) {
            try right_keys.append(a, k);
        } else {
            a.free(k);
        }
    }
    const ghost_key = blk_g: {
        var gi: usize = 0;
        while (true) : (gi += 1) {
            const k = try std.fmt.allocPrint(a, "ghost-{d}", .{gi});
            if ((try entityKeyHash("article", k)) > mid) break :blk_g k;
            a.free(k);
        }
    };
    defer a.free(ghost_key);

    // 1. Populate Parent Shard 101 `[0..max_u64]` + Comment Shard 501 `[0..max_u64]`.
    var p101_dir = try tmp.dir.createDirPathOpen(io, "shard-101", .{});
    defer p101_dir.close(io);
    const w101 = try ShardWorker.open(data_env, native_env, p101_dir, domain, 101, 0, max_u64, boot, art_schema, lane_limits, 64 * 1024);
    defer w101.destroy();

    var com_dir = try tmp.dir.createDirPathOpen(io, "shard-501", .{});
    defer com_dir.close(io);
    const w501 = try ShardWorker.open(data_env, native_env, com_dir, domain, 501, 0, max_u64, boot, com_schema, lane_limits, 64 * 1024);
    defer w501.destroy();

    var outcomes: std.ArrayList(shard_state.ItemOutcome) = .empty;
    defer outcomes.deinit(a);
    var raft_idx: u64 = 1;
    var cur_hlc: hlc.Timestamp = 1000;
    var req_l0_digest: [32]u8 = @splat(0);

    for (0..13) |i| {
        const title_l = if (i % 2 == 0) "burnish distributed split kernel" else "burnish pure engine";
        const json_l = if (i == 0)
            try std.fmt.allocPrint(a,
                "{{\"fields\":{{\"title\":\"{s}\",\"sparse_w\":{{\"indices\":[1],\"values\":[{d:.2}]}},\"vec\":[1.0,{d:.2}]}},\"references\":{{\"related_to\":[{{\"kind\":\"article\",\"key\":\"{s}\"}},{{\"kind\":\"article\",\"key\":\"{s}\"}}]}}}}"
            , .{ title_l, @as(f32, @floatFromInt(i + 1)), @as(f32, @floatFromInt(i)) * 0.1, right_keys.items[0], left_keys.items[1] })
        else
            try std.fmt.allocPrint(a,
                "{{\"fields\":{{\"title\":\"{s}\",\"sparse_w\":{{\"indices\":[1],\"values\":[{d:.2}]}},\"vec\":[1.0,{d:.2}]}}}}"
            , .{ title_l, @as(f32, @floatFromInt(i + 1)), @as(f32, @floatFromInt(i)) * 0.1 });
        defer a.free(json_l);
        const rid_l = try std.fmt.allocPrint(a, "req-L-{d}", .{i});
        defer a.free(rid_l);
        const prep_l = try prepareJsonPut(a, art_schema, domain, left_keys.items[i], rid_l, json_l);
        defer a.free(prep_l.body_owned);
        if (i == 0) req_l0_digest = prep_l.item.request_digest;
        const cmd_l = try shard_state.encodeBatch(a, 101, &.{prep_l.item});
        defer cmd_l.release();
        outcomes.clearRetainingCapacity();
        try w101.applyCommitted(a, raft_idx, 1, cur_hlc, cmd_l.bytes(), &outcomes, null);
        raft_idx += 1;
        cur_hlc += 10;

        const title_r = if (i % 2 == 0) "burnish distributed merge kernel" else "burnish pure engine";
        const json_r = try std.fmt.allocPrint(a,
            "{{\"fields\":{{\"title\":\"{s}\",\"sparse_w\":{{\"indices\":[1],\"values\":[{d:.2}]}},\"vec\":[0.5,{d:.2}]}}}}"
        , .{ title_r, @as(f32, @floatFromInt(i + 1)), @as(f32, @floatFromInt(i + 1)) * 0.2 });
        defer a.free(json_r);
        const rid_r = try std.fmt.allocPrint(a, "req-R-{d}", .{i});
        defer a.free(rid_r);
        const prep_r = try prepareJsonPut(a, art_schema, domain, right_keys.items[i], rid_r, json_r);
        defer a.free(prep_r.body_owned);
        const cmd_r = try shard_state.encodeBatch(a, 101, &.{prep_r.item});
        defer cmd_r.release();
        outcomes.clearRetainingCapacity();
        try w101.applyCommitted(a, raft_idx, 1, cur_hlc, cmd_r.bytes(), &outcomes, null);
        raft_idx += 1;
        cur_hlc += 10;
    }

    // Delete left_keys[12] and right_keys[12] to create tombstones (saving incarnation for CAS check).
    var deleted_left_inc32: [32]u8 = @splat(0);
    {
        const ent_l = w101.engine.state.entities.get(left_keys.items[12]).?;
        @memcpy(deleted_left_inc32[0..16], &ent_l.incarnation);
        const cmd_del = try shard_state.encodeBatch(a, 101, &.{
            .{ .op = .delete, .key = left_keys.items[12], .request_id = "req-del-L12", .request_digest = @splat(0xD1) },
            .{ .op = .delete, .key = right_keys.items[12], .request_id = "req-del-R12", .request_digest = @splat(0xD2) },
        });
        defer cmd_del.release();
        outcomes.clearRetainingCapacity();
        try w101.applyCommitted(a, raft_idx, 1, cur_hlc, cmd_del.bytes(), &outcomes, null);
        raft_idx += 1;
        cur_hlc += 10;
    }

    // Insert 3 comments on Shard 501 pointing to: left_keys[0], right_keys[0], AND dangling `ghost_key`!
    const com_targets = [_][]const u8{ left_keys.items[0], right_keys.items[0], ghost_key };
    var rev_edges_to_101: [3]IncomingReverseEdge = undefined;
    for (com_targets, 0..) |tgt_k, ci| {
        const ckey = try std.fmt.allocPrint(a, "com-{d}", .{ci});
        defer a.free(ckey);
        const cjson = try std.fmt.allocPrint(a,
            "{{\"fields\":{{\"body\":\"praise\"}},\"references\":{{\"on_article\":[{{\"kind\":\"article\",\"key\":\"{s}\"}}]}}}}"
        , .{tgt_k});
        defer a.free(cjson);
        const cprep = try prepareJsonPut(a, com_schema, domain, ckey, ckey, cjson);
        defer a.free(cprep.body_owned);
        const ccmd = try shard_state.encodeBatch(a, 501, &.{cprep.item});
        defer ccmd.release();
        outcomes.clearRetainingCapacity();
        try w501.applyCommitted(a, ci + 1, 1, cur_hlc, ccmd.bytes(), &outcomes, null);
        const oc = outcomes.items[0];
        rev_edges_to_101[ci] = .{
            .field = "on_article",
            .target_key = tgt_k,
            .source_kind = "comment",
            .source_key = try std.fmt.allocPrint(a, "com-{d}", .{ci}),
            .source_incarnation = oc.incarnation,
            .source_revision = oc.revision,
            .source_hlc = cur_hlc,
            .source_index = ci + 1,
            .source_alive = true,
            .present = true,
        };
        cur_hlc += 10;
    }
    defer for (rev_edges_to_101) |e| a.free(e.source_key);
    {
        const rev_buf = try shard_codec.encodeReverseBatch(a, 101, &rev_edges_to_101);
        defer rev_buf.release();
        outcomes.clearRetainingCapacity();
        try w101.applyCommitted(a, raft_idx, 1, cur_hlc, rev_buf.bytes(), &outcomes, null);
        raft_idx += 1;
        cur_hlc += 10;
    }
    const parent_closed_ts = w101.currentClosedTs();
    w501.advanceClosedTs(parent_closed_ts);
    try std.testing.expectEqual(@as(u64, 24), w101.engine.state.live_count);

    const ProbeResult = struct {
        bm25_count: u64,
        bm25_top_score: f32,
        sparse_count: u64,
        sparse_top_score: f32,
        vec_count: u64,
        vec_top_score: f32,
        comment_join_count: u64,
        outgoing_rev_csr_count: u64,
        self_join_count: u64,
    };
    const runParityProbes = struct {
        fn run(
            alloc: A,
            io_: std.Io,
            dom: [16]u8,
            meta: *const meta_state.MetaState,
            handles: []const hlc_query_types.ShardHandle,
            read_ts: hlc.Timestamp,
        ) !ProbeResult {
            var clock = hlc.Clock{ .io = io_ };
            _ = clock.observe(read_ts) catch {};
            var router = hlc_snapshot.SnapshotRouter.init(alloc, 1, &clock);
            defer router.deinit();
            for (handles) |h| try router.observeClosed(h.shard_id, read_ts);
            const qenv = hlc_query_types.ExecutionEnv{ .router = &router, .meta = meta, .local_shards = handles };
            const art_kinds = [_][]const u8{"article"};
            const com_kinds = [_][]const u8{"comment"};
            const mode = wire.types.Mode{ .at_least = .{ .domain = dom, .sequence = read_ts } };

            var r_bm25 = try hlc_query.executeSearch(alloc, qenv, .{
                .kinds = &art_kinds,
                .query = .{ .term = .{ .field = "title", .value = "distributed" } },
                .mode = mode,
                .limit = 30,
            });
            defer r_bm25.deinit();

            const sp_idx = [_]u32{1};
            const sp_val = [_]f32{2.0};
            var r_sp = try hlc_query.executeSearch(alloc, qenv, .{
                .kinds = &art_kinds,
                .query = .match_all,
                .vector = .{ .field = "sparse_w", .scoring = .{ .nearest = .{ .sparse = .{ .indices = &sp_idx, .values = &sp_val } } } },
                .mode = mode,
                .limit = 30,
            });
            defer r_sp.deinit();

            const qvec = [_]f32{ 1.0, 0.0 };
            var r_vec = try hlc_query.executeSearch(alloc, qenv, .{
                .kinds = &art_kinds,
                .query = .match_all,
                .vector = .{ .field = "vec", .scoring = .{ .nearest = .{ .dense = &qvec } } },
                .mode = mode,
                .limit = 30,
            });
            defer r_vec.deinit();

            // Incoming relation join (`article` referenced by `comment` matching `body:"praise"`).
            const com_stage = [_]rels_proto.Stage{.{
                .field = "on_article",
                .direction = .incoming,
                .target_kind = "comment",
                .query = .{ .nodes = &.{.{ .term = .{ .field = "body", .value = "praise" } }}, .root = 0 },
            }};
            var r_cj = try hlc_query.executeSearch(alloc, qenv, .{
                .kinds = &art_kinds,
                .query = .match_all,
                .relations = .{ .stages = &com_stage, .conditions = &.{.{ .exists = .{ .stage = 0 } }}, .root = 0 },
                .mode = mode,
                .limit = 30,
            });
            defer r_cj.deinit();

            // Outgoing relation join (`comment` -> `article` matching `title:"burnish"`):
            // directly exercises `DenseReverse` CSR on the split/merged `article` shards!
            const out_stage = [_]rels_proto.Stage{.{
                .field = "on_article",
                .direction = .outgoing,
                .target_kind = "article",
                .query = .{ .nodes = &.{.{ .term = .{ .field = "title", .value = "burnish" } }}, .root = 0 },
            }};
            var r_oj = try hlc_query.executeSearch(alloc, qenv, .{
                .kinds = &com_kinds,
                .query = .match_all,
                .relations = .{ .stages = &out_stage, .conditions = &.{.{ .exists = .{ .stage = 0 } }}, .root = 0 },
                .mode = mode,
                .limit = 30,
            });
            defer r_oj.deinit();

            // Self-kind outgoing join (`article` referencing `article` matching `title:"merge"`):
            // exercises cross-shard `DenseReverse` CSR for self-kind `left[0] -> right[0]`!
            const self_stage = [_]rels_proto.Stage{.{
                .field = "related_to",
                .direction = .outgoing,
                .target_kind = "article",
                .query = .{ .nodes = &.{.{ .term = .{ .field = "title", .value = "merge" } }}, .root = 0 },
            }};
            var r_sj = try hlc_query.executeSearch(alloc, qenv, .{
                .kinds = &art_kinds,
                .query = .match_all,
                .relations = .{ .stages = &self_stage, .conditions = &.{.{ .exists = .{ .stage = 0 } }}, .root = 0 },
                .mode = mode,
                .limit = 30,
            });
            defer r_sj.deinit();

            return .{
                .bm25_count = r_bm25.total_count,
                .bm25_top_score = if (r_bm25.hits.len != 0) r_bm25.hits[0].score else 0,
                .sparse_count = r_sp.total_count,
                .sparse_top_score = if (r_sp.hits.len != 0) r_sp.hits[0].score else 0,
                .vec_count = r_vec.total_count,
                .vec_top_score = if (r_vec.hits.len != 0) r_vec.hits[0].score else 0,
                .comment_join_count = r_cj.total_count,
                .outgoing_rev_csr_count = r_oj.total_count,
                .self_join_count = r_sj.total_count,
            };
        }
    }.run;

    // Record exact baseline search results on single-shard parent 101.
    var base_probe: ProbeResult = undefined;
    {
        var meta = meta_state.MetaState.init(a);
        defer meta.deinit();
        try meta.seedPlacement(101, "article", 0, max_u64, &.{1}, 1);
        try meta.seedPlacement(501, "comment", 0, max_u64, &.{1}, 1);
        const handles = [_]hlc_query_types.ShardHandle{
            w101.shardHandle(),
            w501.shardHandle(),
        };
        base_probe = try runParityProbes(a, io, domain, &meta, &handles, parent_closed_ts);
    }
    try std.testing.expectEqual(@as(u64, 12), base_probe.bm25_count);
    try std.testing.expectEqual(@as(u64, 24), base_probe.sparse_count);
    try std.testing.expectEqual(@as(u64, 24), base_probe.vec_count);
    try std.testing.expectEqual(@as(u64, 2), base_probe.comment_join_count); // left[0] + right[0] (ghost not alive yet!)
    try std.testing.expectEqual(@as(u64, 2), base_probe.outgoing_rev_csr_count); // com-0 + com-1 (com-2 targets dangling ghost!)
    try std.testing.expectEqual(@as(u64, 1), base_probe.self_join_count); // left[0] -> right[0] ("merge")

    // 2. Export staged snapshot from parent Shard 101 and SPLIT into 201 [0..mid] + 202 [mid+1..max_u64]!
    //    Also seed a durable reverse-purge floor on parent 101 to prove preservation across BOTH split and merge (`ZS-387`).
    {
        w101.lock.lockUncancelable(io);
        defer w101.lock.unlock(io);
        try w101.engine.state.recordReversePurgeFloor("comment", 0, max_u64, 500, 10);
    }
    var p101_stage = try scratch_dir.createDirPathOpen(io, "stage-101", .{});
    defer p101_stage.close(io);
    const p101_parts = try TestStage.exportWorkerToStagedDir(a, io, w101, p101_stage);
    defer a.free(p101_parts);

    var s201_out = try scratch_dir.createDirPathOpen(io, "split-201", .{});
    defer s201_out.close(io);
    var s202_out = try scratch_dir.createDirPathOpen(io, "split-202", .{});
    defer s202_out.close(io);

    var split_res = try splitStagedDir(a, io, io, p101_stage, p101_parts, s201_out, s202_out, .{
        .kind = "article",
        .source_shard_id = 101,
        .source_range_first = 0,
        .source_range_last = max_u64,
        .split_key = mid,
        .left_shard_id = 201,
        .right_shard_id = 202,
        .body_part_bytes = 64 * 1024,
        .closed_hlc = parent_closed_ts,
    });
    defer split_res.deinit(a);

    try std.testing.expectEqual(@as(u64, 12), split_res.left_live_count);
    try std.testing.expectEqual(@as(u64, 12), split_res.right_live_count);
    try std.testing.expectEqual(@as(u64, 12), split_res.left_total_entities); // 12 live + 0 tombstones (`ZS-355`)
    try std.testing.expectEqual(@as(u64, 12), split_res.right_total_entities); // 12 live + 0 tombstones (`ZS-355`)
    try std.testing.expect(split_res.inherited_hlc >= parent_closed_ts);
    try std.testing.expectEqual(@as(u64, 1), split_res.left_reverse_edges); // comment->left[0]
    try std.testing.expectEqual(@as(u64, 3), split_res.right_reverse_edges); // comment->right[0], comment->ghost, left[0]->right[0]

    // 3. Install & mount Child Shards 201 and 202, rebuild + checkpoint, and verify 100% parity!
    var c201_dir = try tmp.dir.createDirPathOpen(io, "shard-201", .{});
    defer c201_dir.close(io);
    var c202_dir = try tmp.dir.createDirPathOpen(io, "shard-202", .{});
    defer c202_dir.close(io);

    {
        const w201 = try TestStage.mountChildFromStagedDir(a, io, data_env, native_env, s201_out, split_res.left_parts, c201_dir, domain, 201, 0, mid, boot, art_schema, lane_limits);
        defer w201.destroy();
        const w202 = try TestStage.mountChildFromStagedDir(a, io, data_env, native_env, s202_out, split_res.right_parts, c202_dir, domain, 202, mid + 1, max_u64, boot, art_schema, lane_limits);
        defer w202.destroy();

        try std.testing.expectEqual(@as(u64, 0), w201.engine.state.applied_index);
        try std.testing.expectEqual(@as(u64, 0), w202.engine.state.applied_index);
        try std.testing.expect(w201.currentClosedTs() >= parent_closed_ts);
        try std.testing.expect(w202.currentClosedTs() >= parent_closed_ts);

        var meta = meta_state.MetaState.init(a);
        defer meta.deinit();
        try meta.seedPlacement(201, "article", 0, mid, &.{1}, 2);
        try meta.seedPlacement(202, "article", mid + 1, max_u64, &.{1}, 2);
        try meta.seedPlacement(501, "comment", 0, max_u64, &.{1}, 1);
        const handles = [_]hlc_query_types.ShardHandle{
            w201.shardHandle(),
            w202.shardHandle(),
            w501.shardHandle(),
        };

        const sp_probe = try runParityProbes(a, io, domain, &meta, &handles, parent_closed_ts);
        try std.testing.expectEqual(base_probe.bm25_count, sp_probe.bm25_count);
        try std.testing.expectApproxEqAbs(base_probe.bm25_top_score, sp_probe.bm25_top_score, 1e-4);
        try std.testing.expectEqual(base_probe.sparse_count, sp_probe.sparse_count);
        try std.testing.expectApproxEqAbs(base_probe.sparse_top_score, sp_probe.sparse_top_score, 1e-4);
        try std.testing.expectEqual(base_probe.vec_count, sp_probe.vec_count);
        try std.testing.expectApproxEqAbs(base_probe.vec_top_score, sp_probe.vec_top_score, 1e-4);
        try std.testing.expectEqual(base_probe.comment_join_count, sp_probe.comment_join_count);
        try std.testing.expectEqual(base_probe.outgoing_rev_csr_count, sp_probe.outgoing_rev_csr_count);
        try std.testing.expectEqual(base_probe.self_join_count, sp_probe.self_join_count);
    }

    // 4. Warm Restart BOTH children directly from disk (`BRIMAGE5` + `shard.ckpt`).
    var pg_left_stage = try scratch_dir.createDirPathOpen(io, "merge-in-201", .{});
    defer pg_left_stage.close(io);
    var pg_right_stage = try scratch_dir.createDirPathOpen(io, "merge-in-202", .{});
    defer pg_right_stage.close(io);
    var pg_left_parts: []StagedPartSpec = &.{};
    defer a.free(pg_left_parts);
    var pg_right_parts: []StagedPartSpec = &.{};
    defer a.free(pg_right_parts);
    var post_ghost_ts: hlc.Timestamp = 0;
    {
        const w201 = try ShardWorker.open(data_env, native_env, c201_dir, domain, 201, 0, mid, boot, art_schema, lane_limits, 64 * 1024);
        defer w201.destroy();
        const w202 = try ShardWorker.open(data_env, native_env, c202_dir, domain, 202, mid + 1, max_u64, boot, art_schema, lane_limits, 64 * 1024);
        defer w202.destroy();

        // 4a. RequestKey idempotency replay & conflict on Child 201 at fresh Raft index = 1!
        {
            const retry_cmd = try shard_state.encodeBatch(a, 201, &.{
                .{ .op = .put, .key = left_keys.items[0], .request_id = "req-L-0", .request_digest = req_l0_digest, .body = "" },
                .{ .op = .put, .key = left_keys.items[0], .request_id = "req-L-0", .request_digest = @splat(0xFE), .body = "" },
            });
            defer retry_cmd.release();
            outcomes.clearRetainingCapacity();
            try w201.applyCommitted(a, 1, 1, cur_hlc, retry_cmd.bytes(), &outcomes, null);
            try std.testing.expectEqual(shard_state.OutcomeTag.applied, outcomes.items[0].tag);
            try std.testing.expect(outcomes.items[0].replayed);
            try std.testing.expectEqual(shard_state.OutcomeTag.rejected_conflict, outcomes.items[1].tag);
            try std.testing.expect(outcomes.items[1].replayed);
            cur_hlc += 10;
        }

        // 4b. Preserved tombstone on Child 201: stale CAS targeting deleted `left_keys[12]` MUST reject!
        {
            const stale_cmd = try shard_state.encodeBatch(a, 201, &.{.{
                .op = .patch,
                .key = left_keys.items[12],
                .request_id = "req-stale-tomb",
                .request_digest = @splat(0xEE),
                .expected_incarnation = deleted_left_inc32,
                .body = "",
            }});
            defer stale_cmd.release();
            outcomes.clearRetainingCapacity();
            try w201.applyCommitted(a, 2, 1, cur_hlc, stale_cmd.bytes(), &outcomes, null);
            try std.testing.expectEqual(shard_state.OutcomeTag.rejected_existence, outcomes.items[0].tag);
            cur_hlc += 10;
        }

        // 4c. Create `ghost_key` on Child 202 at fresh Raft index = 1 -> reconnects dangling `comment` edge!
        {
            const gjson = "{\"fields\":{\"title\":\"burnish reborn ghost\",\"sparse_w\":{\"indices\":[1],\"values\":[1.0]},\"vec\":[0.2,0.2]}}";
            const gprep = try prepareJsonPut(a, art_schema, domain, ghost_key, "req-create-ghost", gjson);
            defer a.free(gprep.body_owned);
            const gcmd = try shard_state.encodeBatch(a, 202, &.{gprep.item});
            defer gcmd.release();
            outcomes.clearRetainingCapacity();
            try w202.applyCommitted(a, 1, 1, cur_hlc, gcmd.bytes(), &outcomes, null);
            try std.testing.expectEqual(shard_state.OutcomeTag.applied, outcomes.items[0].tag);
            try std.testing.expectEqual(@as(u64, 13), w202.engine.state.live_count);
            cur_hlc += 10;
        }

        w201.advanceClosedTs(cur_hlc);
        w202.advanceClosedTs(cur_hlc);
        w501.advanceClosedTs(cur_hlc);
        post_ghost_ts = cur_hlc;

        var meta = meta_state.MetaState.init(a);
        defer meta.deinit();
        try meta.seedPlacement(201, "article", 0, mid, &.{1}, 2);
        try meta.seedPlacement(202, "article", mid + 1, max_u64, &.{1}, 2);
        try meta.seedPlacement(501, "comment", 0, max_u64, &.{1}, 1);
        const handles = [_]hlc_query_types.ShardHandle{
            w201.shardHandle(),
            w202.shardHandle(),
            w501.shardHandle(),
        };

        const warm_probe = try runParityProbes(a, io, domain, &meta, &handles, post_ghost_ts);
        try std.testing.expectEqual(@as(u64, 3), warm_probe.comment_join_count);
        try std.testing.expectEqual(@as(u64, 3), warm_probe.outgoing_rev_csr_count); // ghost reconnected in DenseReverse CSR!
        try std.testing.expectEqual(@as(u64, 1), warm_probe.self_join_count);

        // Advance Child 201's purge floor higher than Child 202's and add a one-sided floor on
        // Child 201 so `mergeEngines` proves conservative minimum `(500, 10)` preservation (`ZS-387`).
        {
            w201.lock.lockUncancelable(io);
            defer w201.lock.unlock(io);
            try w201.engine.state.recordReversePurgeFloor("comment", 0, max_u64, 900, 25);
            try w201.engine.state.recordReversePurgeFloor("only_left", 0, max_u64, 700, 15);
        }

        pg_left_parts = try TestStage.exportWorkerToStagedDir(a, io, w201, pg_left_stage);
        pg_right_parts = try TestStage.exportWorkerToStagedDir(a, io, w202, pg_right_stage);
    }

    // 5. MERGE Child 201 + Child 202 -> Target Shard 301 `[0..max_u64]`!
    var m301_stage = try scratch_dir.createDirPathOpen(io, "merge-out-301", .{});
    defer m301_stage.close(io);
    var merge_res = try mergeStagedDirs(a, io, io, pg_left_stage, pg_left_parts, pg_right_stage, pg_right_parts, m301_stage, .{
        .kind = "article",
        .left_shard_id = 201,
        .left_range_first = 0,
        .left_range_last = mid,
        .right_shard_id = 202,
        .right_range_first = mid + 1,
        .right_range_last = max_u64,
        .target_shard_id = 301,
        .body_part_bytes = 64 * 1024,
        .closed_hlc = post_ghost_ts,
    });
    defer merge_res.deinit(a);

    try std.testing.expectEqual(@as(u64, 25), merge_res.live_count);
    try std.testing.expectEqual(@as(u64, 25), merge_res.total_entities); // 25 live + 0 tombstones (`ZS-355`)
    try std.testing.expectEqual(@as(u64, 3), merge_res.reverse_edges); // 3 cross-kind comment edges only!

    var m301_dir = try tmp.dir.createDirPathOpen(io, "shard-301", .{});
    defer m301_dir.close(io);
    {
        const w301 = try TestStage.mountChildFromStagedDir(a, io, data_env, native_env, m301_stage, merge_res.target_parts, m301_dir, domain, 301, 0, max_u64, boot, art_schema, lane_limits);
        defer w301.destroy();

        // Verify conservative minimum `reverse_purge_floors` preserved on merged Shard 301 (`ZS-387`)!
        try std.testing.expectEqual(@as(usize, 1), w301.engine.state.reverse_purge_floors.items.len);
        const mf = w301.engine.state.reverse_purge_floors.items[0];
        try std.testing.expectEqualStrings("comment", mf.source_kind);
        try std.testing.expectEqual(@as(hlc.Timestamp, 500), mf.before_hlc);
        try std.testing.expectEqual(@as(u64, 10), mf.before_index);

        const active_m_idem = w301.engine.state.idempotency_order.items[w301.engine.state.idempotency_head..];
        try std.testing.expectEqual(w301.engine.state.idempotency.count(), active_m_idem.len);
        try std.testing.expect(w301.engine.state.idempotency.contains("req-L-0"));
        try std.testing.expect(w301.engine.state.idempotency.contains("req-create-ghost"));

        var meta = meta_state.MetaState.init(a);
        defer meta.deinit();
        try meta.seedPlacement(301, "article", 0, max_u64, &.{1}, 3);
        try meta.seedPlacement(501, "comment", 0, max_u64, &.{1}, 1);
        const handles = [_]hlc_query_types.ShardHandle{
            w301.shardHandle(),
            w501.shardHandle(),
        };

        const merged_probe = try runParityProbes(a, io, domain, &meta, &handles, post_ghost_ts);
        try std.testing.expectEqual(@as(u64, 12), merged_probe.bm25_count);
        try std.testing.expectEqual(@as(u64, 25), merged_probe.sparse_count);
        try std.testing.expectEqual(@as(u64, 25), merged_probe.vec_count);
        try std.testing.expectEqual(@as(u64, 3), merged_probe.comment_join_count);
        try std.testing.expectEqual(@as(u64, 3), merged_probe.outgoing_rev_csr_count);
        try std.testing.expectEqual(@as(u64, 1), merged_probe.self_join_count);
    }

    // 6. Warm Restart merged Shard 301 from disk -> verifies 100% persistence across restart!
    {
        const w301 = try ShardWorker.open(data_env, native_env, m301_dir, domain, 301, 0, max_u64, boot, art_schema, lane_limits, 64 * 1024);
        defer w301.destroy();

        var meta = meta_state.MetaState.init(a);
        defer meta.deinit();
        try meta.seedPlacement(301, "article", 0, max_u64, &.{1}, 3);
        try meta.seedPlacement(501, "comment", 0, max_u64, &.{1}, 1);
        const handles = [_]hlc_query_types.ShardHandle{
            w301.shardHandle(),
            w501.shardHandle(),
        };

        const restart_probe = try runParityProbes(a, io, domain, &meta, &handles, post_ghost_ts);
        try std.testing.expectEqual(@as(u64, 3), restart_probe.comment_join_count);
        try std.testing.expectEqual(@as(u64, 3), restart_probe.outgoing_rev_csr_count);
        try std.testing.expectEqual(@as(u64, 1), restart_probe.self_join_count);
    }
}

test "shard_split validates extreme split boundaries, empty dangling shards, schema mismatch, non-adjacent merge, and corrupt bundles" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const envs = @import("../../runtime/environment.zig");
    const budget = @import("../../runtime/budget.zig");
    const model_schema = @import("wimble_kernel").model.schema;
    const source_schema = @import("../source/schema.zig");
    const LaneLimits = @import("../native/lane.zig").Limits;
    const ShardWorker = @import("shard_worker.zig").ShardWorker;
    const max_u64 = std.math.maxInt(u64);

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;
    const data_env = try budget.Budget.createEnvironment(root_env, 64 * 1024 * 1024);
    defer data_env.destroy() catch unreachable;
    const native_env = try budget.Budget.createEnvironment(root_env, 64 * 1024 * 1024);
    defer native_env.destroy() catch unreachable;

    var raw1 = model_schema.Schema.init(a);
    defer raw1.deinit();
    _ = try raw1.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    const s1 = try source_schema.Schema.create(native_env, "doc", &raw1, &.{});
    defer s1.release();

    var raw2 = model_schema.Schema.init(a);
    defer raw2.deinit();
    _ = try raw2.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    _ = try raw2.addField(.{ .name = "extra", .type = .string, .indexed = true, .stored = true });
    const s2 = try source_schema.Schema.create(native_env, "doc", &raw2, &.{});
    defer s2.release();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var scratch = try tmp.dir.createDirPathOpen(io, "scratch", .{});
    defer scratch.close(io);
    var d101 = try tmp.dir.createDirPathOpen(io, "s101", .{});
    defer d101.close(io);
    var d102 = try tmp.dir.createDirPathOpen(io, "s102", .{});
    defer d102.close(io);

    const ll = LaneLimits{ .heap = 16 * 1024 * 1024, .disk = 32 * 1024 * 1024, .mapping = 32 * 1024 * 1024 };
    const w101 = try ShardWorker.open(data_env, native_env, d101, @splat(1), 101, 0, max_u64, @splat(2), s1, ll, 64 * 1024);
    defer w101.destroy();
    const w102 = try ShardWorker.open(data_env, native_env, d102, @splat(1), 102, 1, max_u64, @splat(2), s2, ll, 64 * 1024);
    defer w102.destroy();

    // Add ONLY a dangling reverse edge (0 live entities!) onto Shard 101.
    const rev = [_]IncomingReverseEdge{.{
        .field = "ref",
        .target_key = "dangling-only",
        .source_kind = "other",
        .source_key = "src-1",
        .source_incarnation = @splat(0x11),
        .source_revision = @splat(0x22),
        .source_hlc = 500,
        .source_index = 1,
        .source_alive = true,
        .present = true,
    }};
    {
        const rb = try shard_codec.encodeReverseBatch(a, 101, &rev);
        defer rb.release();
        var oc: std.ArrayList(shard_state.ItemOutcome) = .empty;
        defer oc.deinit(a);
        try w101.applyCommitted(a, 1, 1, 500, rb.bytes(), &oc, null);
    }

    var st101 = try scratch.createDirPathOpen(io, "st-101", .{});
    defer st101.close(io);
    const p101 = try TestStage.exportWorkerToStagedDir(a, io, w101, st101);
    defer a.free(p101);

    var st102 = try scratch.createDirPathOpen(io, "st-102", .{});
    defer st102.close(io);
    const p102 = try TestStage.exportWorkerToStagedDir(a, io, w102, st102);
    defer a.free(p102);

    // 1. Extreme boundary split `split_key = 0` (`[0..0]` + `[1..max_u64]`) preserves dangling edge cleanly.
    var sp0_l = try scratch.createDirPathOpen(io, "sp0-l", .{});
    defer sp0_l.close(io);
    var sp0_r = try scratch.createDirPathOpen(io, "sp0-r", .{});
    defer sp0_r.close(io);
    var sp0 = try splitStagedDir(a, io, io, st101, p101, sp0_l, sp0_r, .{
        .kind = "doc",
        .source_shard_id = 101,
        .source_range_first = 0,
        .source_range_last = max_u64,
        .split_key = 0,
        .left_shard_id = 201,
        .right_shard_id = 202,
        .body_part_bytes = 64 * 1024,
    });
    defer sp0.deinit(a);
    try std.testing.expectEqual(@as(u64, 0), sp0.left_live_count + sp0.right_live_count);
    try std.testing.expectEqual(@as(u64, 1), sp0.left_reverse_edges + sp0.right_reverse_edges);

    // 2. Extreme boundary split `split_key = max_u64 - 1` (`[0..max_u64-1]` + `[max_u64..max_u64]`).
    var st101_b = try scratch.createDirPathOpen(io, "st-101-b", .{});
    defer st101_b.close(io);
    const p101_b = try TestStage.exportWorkerToStagedDir(a, io, w101, st101_b);
    defer a.free(p101_b);
    var sp_hi_l = try scratch.createDirPathOpen(io, "sphi-l", .{});
    defer sp_hi_l.close(io);
    var sp_hi_r = try scratch.createDirPathOpen(io, "sphi-r", .{});
    defer sp_hi_r.close(io);
    var sp_hi = try splitStagedDir(a, io, io, st101_b, p101_b, sp_hi_l, sp_hi_r, .{
        .kind = "doc",
        .source_shard_id = 101,
        .source_range_first = 0,
        .source_range_last = max_u64,
        .split_key = max_u64 - 1,
        .left_shard_id = 203,
        .right_shard_id = 204,
        .body_part_bytes = 64 * 1024,
    });
    defer sp_hi.deinit(a);
    try std.testing.expectEqual(@as(u64, 1), sp_hi.left_reverse_edges + sp_hi.right_reverse_edges);

    // 3. Rejections: split_key == range_last, wrong kind, wrong shard ID, corrupt schema, non-adjacent merge, schema mismatch merge.
    var bad_l = try scratch.createDirPathOpen(io, "bad-l", .{});
    defer bad_l.close(io);
    var bad_r = try scratch.createDirPathOpen(io, "bad-r", .{});
    defer bad_r.close(io);
    try std.testing.expectError(error.InvalidLayoutRequest, splitStagedDir(a, io, io, st101_b, p101_b, bad_l, bad_r, .{
        .kind = "doc",
        .source_shard_id = 101,
        .source_range_first = 0,
        .source_range_last = max_u64,
        .split_key = max_u64,
        .left_shard_id = 205,
        .right_shard_id = 206,
    }));
    try std.testing.expectError(error.WrongEntityKind, splitStagedDir(a, io, io, st101_b, p101_b, bad_l, bad_r, .{
        .kind = "wrong",
        .source_shard_id = 101,
        .source_range_first = 0,
        .source_range_last = max_u64,
        .split_key = 10,
        .left_shard_id = 205,
        .right_shard_id = 206,
    }));
    try std.testing.expectError(error.WrongShardCheckpoint, splitStagedDir(a, io, io, st101_b, p101_b, bad_l, bad_r, .{
        .kind = "doc",
        .source_shard_id = 999,
        .source_range_first = 0,
        .source_range_last = max_u64,
        .split_key = 10,
        .left_shard_id = 205,
        .right_shard_id = 206,
    }));
    var bad_corrupt = try scratch.createDirPathOpen(io, "bad-corrupt", .{});
    defer bad_corrupt.close(io);
    try writeStageFile(io, bad_corrupt, "schema.bin", "BRSHDW01_old");
    try std.testing.expectError(error.InvalidSchemaDefinition, splitStagedDir(a, io, io, bad_corrupt, &.{}, bad_l, bad_r, .{
        .kind = "doc",
        .source_shard_id = 101,
        .source_range_first = 0,
        .source_range_last = max_u64,
        .split_key = 10,
        .left_shard_id = 205,
        .right_shard_id = 206,
    }));
    var sp0_l_in = try scratch.createDirPathOpen(io, "sp0-l-in", .{});
    defer sp0_l_in.close(io);
    try TestStage.copyChildDirToInputStage(a, io, sp0_l, sp0_l_in, sp0.left_parts);
    var sp0_r_in = try scratch.createDirPathOpen(io, "sp0-r-in", .{});
    defer sp0_r_in.close(io);
    try TestStage.copyChildDirToInputStage(a, io, sp0_r, sp0_r_in, sp0.right_parts);
    var bad_m = try scratch.createDirPathOpen(io, "bad-m", .{});
    defer bad_m.close(io);
    try std.testing.expectError(error.InvalidLayoutRequest, mergeStagedDirs(a, io, io, sp0_l_in, sp0.left_parts, sp0_r_in, sp0.right_parts, bad_m, .{
        .kind = "doc",
        .left_shard_id = 201,
        .left_range_first = 0,
        .left_range_last = 0,
        .right_shard_id = 202,
        .right_range_first = 2, // non-adjacent!
        .right_range_last = max_u64,
        .target_shard_id = 301,
    }));
    try std.testing.expectError(error.SchemaChanged, mergeStagedDirs(a, io, io, sp0_l_in, sp0.left_parts, st102, p102, bad_m, .{
        .kind = "doc",
        .left_shard_id = 201,
        .left_range_first = 0,
        .left_range_last = 0,
        .right_shard_id = 102,
        .right_range_first = 1,
        .right_range_last = max_u64,
        .target_shard_id = 301,
    }));
}

test "shard_split resets cross-child source_index for post-split DELETE, preserves live disk on corrupt bundle install, and clears stale bulk buffers on hot reinstall" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const envs = @import("../../runtime/environment.zig");
    const budget = @import("../../runtime/budget.zig");
    const model_schema = @import("wimble_kernel").model.schema;
    const source_schema = @import("../source/schema.zig");
    const LaneLimits = @import("../native/lane.zig").Limits;
    const ShardWorker = @import("shard_worker.zig").ShardWorker;
    const meta_state = @import("meta_state.zig");
    const hlc_snapshot = @import("../query/hlc_snapshot.zig");
    const hlc_query_types = @import("hlc_query_types.zig");
    const hlc_query = @import("hlc_query.zig");
    const wire = @import("../../protocol/client/root.zig");
    const rels_proto = @import("../../protocol/search/relations.zig");

    const max_u64 = std.math.maxInt(u64);
    const mid: u64 = 0x7fff_ffff_ffff_ffff;
    const domain: [16]u8 = @splat(0x5A);
    const boot: [16]u8 = @splat(0x7B);
    const ll = LaneLimits{ .heap = 32 * 1024 * 1024, .disk = 64 * 1024 * 1024, .mapping = 64 * 1024 * 1024 };

    const root_env = try envs.Environment.create(a, io, null);
    defer root_env.destroy() catch unreachable;
    const data_env = try budget.Budget.createEnvironment(root_env, 64 * 1024 * 1024);
    defer data_env.destroy() catch unreachable;
    const native_env = try budget.Budget.createEnvironment(root_env, 64 * 1024 * 1024);
    defer native_env.destroy() catch unreachable;

    var raw = model_schema.Schema.init(a);
    defer raw.deinit();
    _ = try raw.addField(.{ .name = "title", .type = .text, .indexed = true, .stored = true });
    const refs = [_]source_schema.Reference{.{ .name = "link", .target_kind = "item" }};
    const s = try source_schema.Schema.create(native_env, "item", &raw, &refs);
    defer s.release();

    const preparePut = struct {
        fn build(alloc: A, sch: *source_schema.Schema, dom: [16]u8, key: []const u8, rid: []const u8, json_str: []const u8) !struct { item: shard_state.MutationItem, body_owned: []u8 } {
            const lim = wire.values.Limits{ .nodes = json_str.len + 16, .depth = 16 };
            var jdoc = try wire.json.Document.parse(alloc, json_str, lim);
            defer jdoc.deinit();
            var bw = wire.bytes.Writer{};
            try wire.values.write(alloc, &bw, &jdoc.value, lim);
            const bwire = try alloc.alloc(u8, bw.offset);
            defer alloc.free(bwire);
            var bw2 = wire.bytes.Writer{ .bytes = bwire };
            try wire.values.write(alloc, &bw2, &jdoc.value, lim);
            var mw = wire.bytes.Writer{};
            const m = wire.methods.Mutation{ .header = .{ .domain = dom, .operation = .put, .key = .{ .kind = sch.kind, .key = key } }, .body = bwire };
            try wire.methods.writeMutation(&mw, m);
            const mwire = try alloc.alloc(u8, mw.offset);
            defer alloc.free(mwire);
            var mw2 = wire.bytes.Writer{ .bytes = mwire };
            try wire.methods.writeMutation(&mw2, m);
            const r = try shard_codec.prepareSdkMutation(alloc, sch, dom, rid, mwire, 1 << 20);
            var it = r.item;
            it.key = key;
            return .{ .item = it, .body_owned = r.body_owned };
        }
    }.build;

    const k_left = blk_l: {
        var i: usize = 0;
        while (true) : (i += 1) {
            const k = try std.fmt.allocPrint(a, "L-{d}", .{i});
            if ((try entityKeyHash("item", k)) <= mid) break :blk_l k;
            a.free(k);
        }
    };
    defer a.free(k_left);
    const k_right = blk_r: {
        var i: usize = 0;
        while (true) : (i += 1) {
            const k = try std.fmt.allocPrint(a, "R-{d}", .{i});
            if ((try entityKeyHash("item", k)) > mid) break :blk_r k;
            a.free(k);
        }
    };
    defer a.free(k_right);

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var scratch = try tmp.dir.createDirPathOpen(io, "scratch", .{});
    defer scratch.close(io);
    var d101 = try tmp.dir.createDirPathOpen(io, "s101", .{});
    defer d101.close(io);
    var d201 = try tmp.dir.createDirPathOpen(io, "s201", .{});
    defer d201.close(io);
    var d202 = try tmp.dir.createDirPathOpen(io, "s202", .{});
    defer d202.close(io);

    // 1. Write k_left -> k_right at high Raft index = 500 on Parent 101.
    const w101 = try ShardWorker.open(data_env, native_env, d101, domain, 101, 0, max_u64, boot, s, ll, 64 * 1024);
    defer w101.destroy();
    var outcomes: std.ArrayList(shard_state.ItemOutcome) = .empty;
    defer outcomes.deinit(a);
    const t_parent: hlc.Timestamp = 5000;
    {
        const jl = try std.fmt.allocPrint(a, "{{\"fields\":{{\"title\":\"src\"}},\"references\":{{\"link\":[{{\"kind\":\"item\",\"key\":\"{s}\"}}]}}}}", .{k_right});
        defer a.free(jl);
        const pl = try preparePut(a, s, domain, k_left, "r-l", jl);
        defer a.free(pl.body_owned);
        const pr = try preparePut(a, s, domain, k_right, "r-r", "{\"fields\":{\"title\":\"target\"}}");
        defer a.free(pr.body_owned);
        const cmd = try shard_state.encodeBatch(a, 101, &.{ pl.item, pr.item });
        defer cmd.release();
        try w101.applyCommitted(a, 500, 1, t_parent, cmd.bytes(), &outcomes, null);
    }

    // 2. Verify `prepareStagedSnapshotDir` with truncated staged `.brb` part fails cleanly and leaves live disk untouched!
    {
        _ = try w101.saveCheckpointDiskWithFence(null);
        var bad_stage = try scratch.createDirPathOpen(io, "bad-101", .{});
        defer bad_stage.close(io);
        const bad_parts = try TestStage.exportWorkerToStagedDir(a, io, w101, bad_stage);
        defer a.free(bad_parts);
        var sname_buf: [40]u8 = undefined;
        const sname = shard_engine.formatStagedPartFileName(&sname_buf, bad_parts[0].pid);
        const orig_bytes = try readStageFileAlloc(a, io, bad_stage, sname);
        defer a.free(orig_bytes);
        try writeStageFile(io, bad_stage, sname, orig_bytes[0 .. orig_bytes.len - 5]);
        try std.testing.expectError(
            error.CorruptBodyBlock,
            shard_engine.prepareStagedSnapshotDir(a, io, io, bad_stage, 101, bad_parts, null, null, null),
        );
        // Live shard on d101 MUST still open cleanly with both entities intact!
        var check_eng = try ShardEngine.open(a, io, d101, 101, 64 * 1024);
        defer check_eng.deinit();
        try std.testing.expectEqual(@as(u64, 2), check_eng.state.live_count);
    }

    // 3. Split Parent 101 -> Child 201 [0..mid] + Child 202 [mid+1..max_u64] via `splitStagedDir`.
    //    Verify newly cross-child edge `k_left -> k_right` resets `source_index == 0`!
    var st101 = try scratch.createDirPathOpen(io, "st-101", .{});
    defer st101.close(io);
    const p101 = try TestStage.exportWorkerToStagedDir(a, io, w101, st101);
    defer a.free(p101);
    var sp_l = try scratch.createDirPathOpen(io, "sp-l", .{});
    defer sp_l.close(io);
    var sp_r = try scratch.createDirPathOpen(io, "sp-r", .{});
    defer sp_r.close(io);
    var sp = try splitStagedDir(a, io, io, st101, p101, sp_l, sp_r, .{
        .kind = "item",
        .source_shard_id = 101,
        .source_range_first = 0,
        .source_range_last = max_u64,
        .split_key = mid,
        .left_shard_id = 201,
        .right_shard_id = 202,
        .body_part_bytes = 64 * 1024,
    });
    defer sp.deinit(a);
    const rev_r_bytes = try readStageFileAlloc(a, io, sp_r, "reverse.bin");
    defer a.free(rev_r_bytes);
    const rev_r = try shard_codec.decodeReverseBatch(a, rev_r_bytes);
    defer a.free(rev_r.edges);
    try std.testing.expectEqual(@as(usize, 1), rev_r.edges.len);
    try std.testing.expectEqual(@as(u64, 0), rev_r.edges[0].source_index);

    // Mount Child 201 & Child 202, then DELETE `k_left` on Child 201 at fresh Raft `index = 1`
    // and SAME `hlc_ts == t_parent`: the emitted `present=false` delta MUST remove the edge on Child 202!
    const w201 = try TestStage.mountChildFromStagedDir(a, io, data_env, native_env, sp_l, sp.left_parts, d201, domain, 201, 0, mid, boot, s, ll);
    defer w201.destroy();
    const w202 = try TestStage.mountChildFromStagedDir(a, io, data_env, native_env, sp_r, sp.right_parts, d202, domain, 202, mid + 1, max_u64, boot, s, ll);
    defer w202.destroy();
    var orig_r_stage = try scratch.createDirPathOpen(io, "orig-r-202", .{});
    defer orig_r_stage.close(io);
    const orig_r_parts = try TestStage.exportWorkerToStagedDir(a, io, w202, orig_r_stage);
    defer a.free(orig_r_parts);

    var rev_deltas: std.ArrayList(@import("shard_worker.zig").OutgoingReverseDelta) = .empty;
    defer {
        for (rev_deltas.items) |*d| d.deinit(a);
        rev_deltas.deinit(a);
    }
    {
        const del_cmd = try shard_state.encodeBatch(a, 201, &.{.{
            .op = .delete,
            .key = k_left,
            .request_id = "r-del-l",
            .request_digest = @splat(0xDD),
        }});
        defer del_cmd.release();
        outcomes.clearRetainingCapacity();
        try w201.applyCommitted(a, 1, 1, t_parent, del_cmd.bytes(), &outcomes, &rev_deltas);
        try std.testing.expectEqual(@as(usize, 1), rev_deltas.items.len);
        try std.testing.expect(!rev_deltas.items[0].edge.present);

        // Deliver `present=false` edge `(hlc=t_parent, idx=1)` onto Child 202 -> MUST NOT be dropped!
        const rbuf = try shard_codec.encodeReverseBatch(a, 202, &.{rev_deltas.items[0].edge});
        defer rbuf.release();
        outcomes.clearRetainingCapacity();
        try w202.applyCommitted(a, 1, 1, t_parent + 1, rbuf.bytes(), &outcomes, null);
        w201.advanceClosedTs(t_parent + 1);
    }

    // Verify outgoing reverse join on Child 202 now returns 0 (edge cleanly removed!).
    {
        var meta = meta_state.MetaState.init(a);
        defer meta.deinit();
        try meta.seedPlacement(201, "item", 0, mid, &.{1}, 2);
        try meta.seedPlacement(202, "item", mid + 1, max_u64, &.{1}, 2);
        var clock = hlc.Clock{ .io = io };
        _ = clock.observe(t_parent + 1) catch {};
        var router = hlc_snapshot.SnapshotRouter.init(a, 1, &clock);
        defer router.deinit();
        try router.observeClosed(201, t_parent + 1);
        try router.observeClosed(202, t_parent + 1);
        const handles = [_]hlc_query_types.ShardHandle{
            w201.shardHandle(),
            w202.shardHandle(),
        };
        const qenv = hlc_query_types.ExecutionEnv{ .router = &router, .meta = &meta, .local_shards = &handles };
        const stg = [_]rels_proto.Stage{.{ .field = "link", .direction = .outgoing, .target_kind = "item" }};
        var out = try hlc_query.executeSearch(a, qenv, .{
            .kinds = &.{"item"},
            .query = .match_all,
            .relations = .{ .stages = &stg, .conditions = &.{.{ .exists = .{ .stage = 0 } }}, .root = 0 },
            .mode = .{ .at_least = .{ .domain = domain, .sequence = t_parent + 1 } },
            .limit = 10,
        });
        defer out.deinit();
        try std.testing.expectEqual(@as(u64, 0), out.total_count);
    }

    // 4. Verify hot `resetSchemaAndRebuildWithReverseLocked` clears pending `bulk_docs` so stale
    //    buffered docs are NEVER flushed on top of a reinstalled snapshot!
    {
        const stale_key = blk_s: {
            var i: usize = 0;
            while (true) : (i += 1) {
                const k = try std.fmt.allocPrint(a, "stale-bulk-{d}", .{i});
                if ((try entityKeyHash("item", k)) > mid) break :blk_s k;
                a.free(k);
            }
        };
        defer a.free(stale_key);
        var sp_put = try preparePut(a, s, domain, stale_key, "r-stale-bulk", "{\"fields\":{\"title\":\"phantom\"}}");
        defer a.free(sp_put.body_owned);
        sp_put.item.is_bulk_ingest = true;
        const bcmd = try shard_state.encodeBatch(a, 202, &.{sp_put.item});
        defer bcmd.release();
        outcomes.clearRetainingCapacity();
        try w202.applyCommitted(a, 2, 1, t_parent + 2, bcmd.bytes(), &outcomes, null);
        try std.testing.expectEqual(@as(usize, 1), w202.bulk.docs.items.len);

        // Hot-reinstall original `orig_r_stage` (which has ONLY `k_right`, NOT `stale_key`).
        _ = try shard_engine.prepareStagedSnapshotDir(a, io, io, orig_r_stage, 202, orig_r_parts, null, null, null);
        {
            w202.ckpt_lock.lockUncancelable(io);
            defer w202.ckpt_lock.unlock(io);
            {
                w202.lock.lockUncancelable(io);
                defer w202.lock.unlock(io);
                {
                    w202.body_gate.beginReinstall(io);
                    defer w202.body_gate.endReinstall(io);
                    try shard_engine.commitStagedSnapshotIntoShardDir(a, io, orig_r_stage, w202.dir, 202, orig_r_parts);
                    const inst = try ShardEngine.open(w202.data_allocator, io, w202.dir, 202, 64 * 1024);
                    w202.replaceEngineLocked(inst);
                }
                try w202.resetSchemaAndRebuildWithReverseLocked(s, rev_r.edges);
                try std.testing.expectEqual(@as(usize, 0), w202.bulk.docs.items.len);
            }
            _ = try w202.saveCheckpointDiskWithFenceLocked(null);
        }
        try std.testing.expectEqual(@as(u64, 1), w202.indexer.current.statistics().documents);
    }
}
