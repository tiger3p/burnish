//! Logical live corpus counters, independent of native segment layout.
//! Terms live in a Tree-free additive sorted run stack (`TermTable`), avoiding
//! per-term heap `Blob`s and B-tree mutations while keeping exact global counts.
const std = @import("std");
const A = std.mem.Allocator;
const doc_stats = @import("wimble_kernel").index.prepare.term_stats;
const SegmentStats = @import("wimble_kernel").index.write.segment_stats.SegmentStats;
const RunMap = @import("run_map.zig").RunMap;
const term_stats = @import("term_stats.zig");
const MemRun = @import("mem_run.zig").MemRun;
pub const TermTable = term_stats.TermTable;
pub const Delta = @import("statistics_delta.zig").Delta;
pub const Field = struct { documents: u64 = 0, tokens: u64 = 0, sum_doc_freq: u64 = 0 };
pub const Term = struct { documents: u64 = 0, frequency: u64 = 0 };

pub const Statistics = struct {
    fields: RunMap = .{},
    terms: TermTable = .{},
    sparse: @import("sparse_statistics.zig").Sparse = .{},
    documents: u64 = 0,
    version: u64 = 0,

    pub fn fork(self: Statistics) !Statistics {
        var out = Statistics{ .documents = self.documents, .version = self.version };
        errdefer out.deinit();
        out.fields = try self.fields.fork();
        out.terms = try self.terms.fork();
        out.sparse = try self.sparse.fork();
        return out;
    }

    pub fn deinit(self: *Statistics) void {
        self.fields.deinit();
        self.terms.deinit();
        self.sparse.deinit();
    }

    pub fn field(self: *const Statistics, fid: u16) !Field {
        var key: [2]u8 = undefined;
        std.mem.writeInt(u16, &key, fid, .big);
        const val = try self.fields.get(&key) orelse return .{};
        defer val.deinit();
        const bytes = val.bytes;
        if (bytes.len != 24) return error.CorruptMap;
        return .{ .documents = read(bytes[0..8]), .tokens = read(bytes[8..16]), .sum_doc_freq = read(bytes[16..24]) };
    }

    pub fn term(self: *const Statistics, a: A, fid: u16, text: []const u8) !Term {
        var stack_buf: [128]u8 = undefined;
        if (text.len + 2 <= stack_buf.len) {
            std.mem.writeInt(u16, stack_buf[0..2], fid, .big);
            @memcpy(stack_buf[2..][0..text.len], text);
            return self.termEncoded(stack_buf[0 .. 2 + text.len]);
        }
        const key = try termKey(a, fid, text);
        defer a.free(key);
        return self.termEncoded(key);
    }

    fn termEncoded(self: *const Statistics, key: []const u8) !Term {
        const pair = try self.terms.sum(key);
        if (pair.documents < 0 or pair.frequency < 0) return error.InvalidStatisticsDelta;
        return .{ .documents = @intCast(pair.documents), .frequency = @intCast(pair.frequency) };
    }

    pub const TermSearcher = struct {
        inner: TermTable.Searcher,

        pub fn init(a: A, stats: *const Statistics) A.Error!TermSearcher {
            return .{ .inner = try TermTable.Searcher.init(a, &stats.terms) };
        }

        pub fn deinit(self: *TermSearcher, a: A) void {
            self.inner.deinit(a);
        }

        pub fn term(self: *TermSearcher, a: A, fid: u16, text: []const u8) !Term {
            var stack_buf: [128]u8 = undefined;
            if (text.len + 2 <= stack_buf.len) {
                std.mem.writeInt(u16, stack_buf[0..2], fid, .big);
                @memcpy(stack_buf[2..][0..text.len], text);
                return self.termEncoded(stack_buf[0 .. 2 + text.len]);
            }
            const key = try termKey(a, fid, text);
            defer a.free(key);
            return self.termEncoded(key);
        }

        fn termEncoded(self: *TermSearcher, key: []const u8) !Term {
            const pair = try self.inner.sum(key);
            if (pair.documents < 0 or pair.frequency < 0) return error.InvalidStatisticsDelta;
            return .{ .documents = @intCast(pair.documents), .frequency = @intCast(pair.frequency) };
        }
    };

    /// Single-input callers use the same cohort algorithm, not another apply path.
    pub fn apply(self: *Statistics, a: A, before: ?*const doc_stats.DocumentStats, after: ?*const doc_stats.DocumentStats, version: u64) !void {
        var changes = Delta.init(a);
        defer changes.deinit();
        try changes.add(before, after, version);
        if (!changes.hasLexicalChanges()) changes.version = self.version;
        try self.applyDelta(a, &changes);
    }

    /// Directly ingest pre-sorted segment-level lexical statistics emitted by
    /// `IndexWriter.flushSegment` — packs straight into one flat `MemRun` with
    /// zero per-document hashing or re-sorting.
    pub fn applySegmentStats(self: *Statistics, a: A, stats: *const SegmentStats, version: u64) !void {
        if (stats.documents == 0 and stats.fields.len == 0 and stats.terms.len == 0) {
            self.version = @max(self.version, version);
            return;
        }
        var next = try self.fork();
        errdefer next.deinit();
        next.documents = try std.math.add(u64, next.documents, stats.documents);
        for (stats.fields) |f| {
            if (f.documents == 0 and f.tokens == 0 and f.sum_doc_freq == 0) continue;
            var key: [2]u8 = undefined;
            std.mem.writeInt(u16, &key, f.fid, .big);
            var change = FieldChange{
                .delta = .{
                    .documents = @intCast(f.documents),
                    .tokens = @intCast(f.tokens),
                    .sum_doc_freq = @intCast(f.sum_doc_freq),
                },
                .max_documents = next.documents,
            };
            try next.fields.update(a, &key, &change, FieldChange.apply);
        }
        if (stats.terms.len != 0) {
            var builder = MemRun.Builder.init(a);
            defer builder.deinit();
            var val_buf: [20]u8 = undefined;
            for (stats.terms, 0..) |entry, i| {
                if (entry.doc_freq == 0 and entry.total_freq == 0) continue;
                try builder.add(
                    stats.keyAt(i),
                    term_stats.encodeDelta(&val_buf, .{
                        .documents = @intCast(entry.doc_freq),
                        .frequency = @intCast(entry.total_freq),
                    }),
                );
            }
            if (builder.records > 0) {
                const run = try builder.finish();
                errdefer run.release();
                try next.terms.pushOwnedRun(a, run);
            }
        }
        next.version = @max(next.version, version);
        self.deinit();
        self.* = next;
    }

    /// The same step cursor serves ordinary private builders and pressure
    /// draining. Term contributions pack atomically into one flat `MemRun`; an
    /// allocation refusal leaves `phase == .terms` intact for clean retry.
    pub const Apply = struct {
        changes: *const Delta,
        phase: enum { documents, fields, terms, sparse, done } = .documents,
        fields: ?@FieldType(Delta, "fields").Iterator = null,
        field_pending: ?struct { id: u16, delta: @import("statistics_delta.zig").Field } = null,
        sparse: ?@import("sparse_statistics.zig").Sparse.Apply = null,

        pub fn init(changes: *Delta) Apply {
            changes.seal();
            return .{ .changes = changes };
        }

        pub fn advance(self: *Apply, target: *Statistics, a: A) !bool {
            switch (self.phase) {
                .documents => {
                    target.documents = try @import("statistics_delta.zig").absolute(target.documents, self.changes.documents);
                    self.phase = .fields;
                },
                .fields => {
                    if (self.field_pending == null) {
                        if (self.fields == null) self.fields = self.changes.fields.iterator();
                        const entry = self.fields.?.next() orelse {
                            self.phase = .terms;
                            return false;
                        };
                        const d = entry.value_ptr.*;
                        if (d.documents == 0 and d.tokens == 0 and d.sum_doc_freq == 0) return false;
                        self.field_pending = .{ .id = entry.key_ptr.*, .delta = d };
                    }
                    const pending = self.field_pending.?;
                    var key: [2]u8 = undefined;
                    std.mem.writeInt(u16, &key, pending.id, .big);
                    var change = FieldChange{ .delta = pending.delta, .max_documents = target.documents };
                    try target.fields.update(a, &key, &change, FieldChange.apply);
                    self.field_pending = null;
                },
                .terms => {
                    var builder = MemRun.Builder.init(a);
                    defer builder.deinit();
                    var cached_field: ?struct { id: u16, documents: u64 } = null;
                    var val_buf: [20]u8 = undefined;
                    for (0..self.changes.terms.len) |i| {
                        const entry = self.changes.sortedTerm(i);
                        if (entry.counts.documents == 0 and entry.counts.frequency == 0) continue;
                        const df_delta = std.math.cast(i64, entry.counts.documents) orelse return error.InvalidStatisticsDelta;
                        const tf_delta = std.math.cast(i64, entry.counts.frequency) orelse return error.InvalidStatisticsDelta;
                        const fid = entry.key.field();
                        if (cached_field == null or cached_field.?.id != fid) {
                            cached_field = .{ .id = fid, .documents = (try target.field(fid)).documents };
                        }
                        const max_docs = cached_field.?.documents;
                        if (df_delta < 0 or tf_delta < 0 or df_delta > tf_delta) {
                            // Negative delta OR mixed update+insert batch (`df_delta > tf_delta >= 0`,
                            // e.g. updating a 2-tf doc to 1-tf while inserting a new 1-tf doc ->
                            // `df=+1, tf=0`): verify exact post-apply invariant against prior runs (`ZS-366`).
                            const prior = try target.terms.sum(entry.key.encoded);
                            const next_df = try @import("statistics_delta.zig").absolute(@intCast(prior.documents), entry.counts.documents);
                            const next_tf = try @import("statistics_delta.zig").absolute(@intCast(prior.frequency), entry.counts.frequency);
                            if (next_df > max_docs or next_df > next_tf) return error.InvalidStatisticsDelta;
                        } else {
                            // Pure insert fast-path (`0 <= df_delta <= tf_delta`): zero lookups into prior runs!
                            if (@as(u64, @intCast(df_delta)) > max_docs) return error.InvalidStatisticsDelta;
                        }
                        try builder.add(entry.key.encoded, term_stats.encodeDelta(&val_buf, .{ .documents = df_delta, .frequency = tf_delta }));
                    }
                    if (builder.records > 0) {
                        const run = try builder.finish();
                        errdefer run.release();
                        try target.terms.pushOwnedRun(a, run);
                    }
                    self.phase = .sparse;
                    return false;
                },
                .sparse => {
                    if (self.sparse == null) self.sparse = .{ .changes = &self.changes.sparse };
                    if (!try self.sparse.?.advance(&target.sparse, a)) return false;
                    target.version = @max(target.version, self.changes.version);
                    self.phase = .done;
                    return true;
                },
                .done => return true,
            }
            return false;
        }
    };

    pub fn applyDelta(self: *Statistics, a: A, changes: *Delta) !void {
        var cursor = Apply.init(changes);
        while (!try cursor.advance(self, a)) {}
    }

    pub const Cursor = struct {
        iterator: TermTable.Iterator,
        field: [2]u8,

        pub fn deinit(self: *Cursor) void {
            self.iterator.deinit();
        }

        pub fn next(self: *Cursor) !?struct { text: []const u8, counts: Term } {
            while (try self.iterator.nextSummed()) |entry| {
                if (!std.mem.startsWith(u8, entry.key, &self.field)) return null;
                if (entry.delta.documents < 0 or entry.delta.frequency < 0) return error.InvalidStatisticsDelta;
                if (entry.delta.documents != 0) {
                    return .{
                        .text = entry.key[2..],
                        .counts = .{
                            .documents = @intCast(entry.delta.documents),
                            .frequency = @intCast(entry.delta.frequency),
                        },
                    };
                }
            }
            return null;
        }
    };

    pub fn dictionary(self: *const Statistics, a: A, fid: u16, prefix: []const u8) !Cursor {
        const key = try termKey(a, fid, prefix);
        defer a.free(key);
        return .{ .iterator = self.terms.iterator(key), .field = key[0..2].* };
    }
};

const FieldChange = struct {
    delta: @import("statistics_delta.zig").Field,
    max_documents: u64,
    bytes: [24]u8 = undefined,
    fn apply(self: *FieldChange, old: ?[]const u8) ![]const u8 {
        if (old) |b| if (b.len != 24) return error.CorruptMap;
        const absolute = @import("statistics_delta.zig").absolute;
        const documents = try absolute(if (old) |b| read(b[0..8]) else 0, self.delta.documents);
        if (documents > self.max_documents) return error.InvalidStatisticsDelta;
        write(self.bytes[0..8], documents);
        write(self.bytes[8..16], try absolute(if (old) |b| read(b[8..16]) else 0, self.delta.tokens));
        write(self.bytes[16..24], try absolute(if (old) |b| read(b[16..24]) else 0, self.delta.sum_doc_freq));
        return &self.bytes;
    }
};

fn termKey(a: A, fid: u16, text: []const u8) ![]u8 {
    const key = try a.alloc(u8, try std.math.add(usize, 2, text.len));
    std.mem.writeInt(u16, key[0..2], fid, .big);
    @memcpy(key[2..], text);
    return key;
}
fn read(bytes: []const u8) u64 {
    return std.mem.readInt(u64, bytes[0..8], .little);
}
fn write(bytes: []u8, value: u64) void {
    std.mem.writeInt(u64, bytes[0..8], value, .little);
}

test "ZS-366 Statistics.Apply accepts mixed update+insert batch (df_delta > tf_delta >= 0) and rejects corrupt field value" {
    const a = std.testing.allocator;
    var schema = @import("wimble_kernel").model.schema.Schema.init(a);
    defer schema.deinit();
    _ = try schema.addField(.{ .name = "text", .type = .text, .analyzer = "whitespace" });
    const binding = try @import("wimble_kernel").index.catalog.native_schema.NativeSchema.copy(a, &schema);
    defer binding.release();

    var s_old = try doc_stats.DocumentStats.analyze(a, binding, .{ .fields = &.{.{ .field = 0, .value = .{ .string = "foo foo" } }} });
    defer s_old.deinit();
    var s_one = try doc_stats.DocumentStats.analyze(a, binding, .{ .fields = &.{.{ .field = 0, .value = .{ .string = "foo" } }} });
    defer s_one.deinit();

    var stats: Statistics = .{};
    defer stats.deinit();
    // Seed Doc A ("foo foo") -> df=1, tf=2.
    try stats.apply(a, null, &s_old, 1);

    // Mixed batch: update Doc A ("foo foo" -> "foo", Δdf=0, Δtf=-1) AND insert Doc B ("foo", Δdf=+1, Δtf=+1)
    // -> net Δdf=+1 > Δtf=0 >= 0, final df=2 == tf=2 (valid!).
    var mixed = Delta.init(a);
    defer mixed.deinit();
    try mixed.add(&s_old, &s_one, 2);
    try mixed.add(null, &s_one, 2);
    try stats.applyDelta(a, &mixed);
    try std.testing.expectEqual(@as(u64, 2), stats.documents);
    const tfoo = try stats.term(a, 0, "foo");
    try std.testing.expectEqual(@as(u64, 2), tfoo.documents);
    try std.testing.expectEqual(@as(u64, 2), tfoo.frequency);

    // Corrupt field map value (< 24 bytes) returns `error.CorruptMap` instead of panicking.
    var bad_key: [2]u8 = undefined;
    std.mem.writeInt(u16, &bad_key, 0, .big);
    try stats.fields.put(a, &bad_key, "short");
    try std.testing.expectError(error.CorruptMap, stats.field(0));
}
