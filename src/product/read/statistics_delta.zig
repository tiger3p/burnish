//! Owned cohort contributions for UPDATE/DELETE `before`-document subtraction
//! and standalone sparse/lexical deltas. Pure inserts bypass `Delta` entirely
//! and apply pre-sorted `SegmentStats` emitted directly by `IndexWriter`.
const std = @import("std");
const A = std.mem.Allocator;
const doc_stats = @import("wimble_kernel").index.prepare.term_stats;
const term_order = @import("wimble_kernel").index.term_order;

pub const Field = struct { documents: i64 = 0, tokens: i64 = 0, sum_doc_freq: i64 = 0 };
pub const Term = struct { documents: i64 = 0, frequency: i64 = 0 };
pub const Key = struct {
    encoded: []const u8,
    pub fn field(self: Key) u16 {
        return std.mem.readInt(u16, self.encoded[0..2], .big);
    }
    fn text(self: Key) []const u8 {
        return self.encoded[2..];
    }
};

const TermVocab = struct {
    allocator: A,
    storage: std.heap.ArenaAllocator,
    map: std.StringArrayHashMapUnmanaged(void) = .empty,

    fn init(a: A) TermVocab {
        return .{ .allocator = a, .storage = .init(a) };
    }

    fn deinit(self: *TermVocab) void {
        self.map.deinit(self.allocator);
        self.storage.deinit();
    }

    fn keys(self: *const TermVocab) []const []const u8 {
        return self.map.keys();
    }

    fn intern(self: *TermVocab, fid: u16, term_text: []const u8) !usize {
        var stack_buf: [258]u8 = undefined;
        var heap_buf: ?[]u8 = null;
        defer if (heap_buf) |b| self.allocator.free(b);
        const key: []u8 = if (2 + term_text.len <= stack_buf.len)
            stack_buf[0 .. 2 + term_text.len]
        else blk: {
            heap_buf = try self.allocator.alloc(u8, 2 + term_text.len);
            break :blk heap_buf.?;
        };
        std.mem.writeInt(u16, key[0..2], fid, .big);
        @memcpy(key[2..], term_text);
        const gop = try self.map.getOrPut(self.allocator, key);
        if (!gop.found_existing) {
            errdefer _ = self.map.pop();
            gop.key_ptr.* = try self.storage.allocator().dupe(u8, key);
        }
        return gop.index;
    }
};

pub const Delta = struct {
    allocator: A,
    vocabulary: TermVocab,
    terms: std.MultiArrayList(struct { counts: Term, order: term_order.Ref }) = .empty,
    fields: std.AutoHashMapUnmanaged(u16, Field) = .empty,
    sealed: bool = false,
    sparse: @import("sparse_statistics.zig").Delta = .{},
    documents: i64 = 0,
    version: u64 = 0,
    schema: ?[32]u8 = null,

    pub fn init(a: A) Delta {
        return .{ .allocator = a, .vocabulary = .init(a) };
    }
    pub fn deinit(self: *Delta) void {
        self.terms.deinit(self.allocator);
        self.vocabulary.deinit();
        self.fields.deinit(self.allocator);
        self.sparse.deinit(self.allocator);
    }
    pub fn hasLexicalChanges(self: *const Delta) bool {
        if (self.documents != 0) return true;
        var fields = self.fields.valueIterator();
        while (fields.next()) |value| if (value.documents != 0 or value.tokens != 0 or value.sum_doc_freq != 0) return true;
        for (self.terms.items(.counts)) |value| if (value.documents != 0 or value.frequency != 0) return true;
        return false;
    }
    fn ensureCounts(self: *Delta) !void {
        const length = self.vocabulary.keys().len;
        if (length <= self.terms.len) return;
        if (length > std.math.maxInt(u32)) return error.TooManyTerms;
        const old = self.terms.len;
        try self.terms.resize(self.allocator, length);
        @memset(self.terms.items(.counts)[old..], .{});
    }
    pub fn seal(self: *Delta) void {
        if (self.sealed) return;
        term_order.sortInto(self.terms.items(.order), self.vocabulary.keys()[0..self.terms.len]);
        self.sealed = true;
    }
    pub fn sortedTerm(self: *const Delta, position: usize) struct { key: Key, counts: Term } {
        std.debug.assert(self.sealed);
        const id = self.terms.items(.order)[position].index;
        return .{ .key = .{ .encoded = self.vocabulary.keys()[id] }, .counts = self.terms.items(.counts)[id] };
    }

    pub const Contribution = struct {
        before: ?*const doc_stats.DocumentStats,
        after: ?*const doc_stats.DocumentStats,
        version: u64,
        phase: enum { header, field, terms, done } = .header,
        field: usize = 0,
        x: usize = 0,
        y: usize = 0,
        const empty = doc_stats.Field{};
        fn count(self: *const Contribution) usize {
            return if (self.before) |image| image.fields().len else if (self.after) |image| image.fields().len else 0;
        }
        pub fn advance(self: *Contribution, delta: *Delta) !bool {
            if (delta.sealed and self.phase != .done) return error.StatisticsDeltaSealed;
            switch (self.phase) {
                .done => return true,
                .header => {
                    for ([_]?*const doc_stats.DocumentStats{ self.before, self.after }) |value| if (value) |image| {
                        const fingerprint = image.schemaFingerprint();
                        if (delta.schema) |prior| {
                            if (!std.mem.eql(u8, &prior, &fingerprint)) return error.StatisticsSchemaMismatch;
                        } else delta.schema = fingerprint;
                    };
                    if (self.before != null and self.after != null and self.before.?.fields().len != self.after.?.fields().len) return error.StatisticsSchemaMismatch;
                    delta.documents = try std.math.add(i64, delta.documents, @as(i64, @intFromBool(self.after != null)) - @as(i64, @intFromBool(self.before != null)));
                    delta.version = @max(delta.version, self.version);
                    self.phase = .field;
                },
                .field => {
                    if (self.field == self.count()) {
                        self.phase = .done;
                        return true;
                    }
                    const prior = if (self.before) |image| image.fields()[self.field] else empty;
                    const next = if (self.after) |image| image.fields()[self.field] else empty;
                    const entry = try delta.fields.getOrPut(delta.allocator, @intCast(self.field));
                    if (!entry.found_existing) entry.value_ptr.* = .{};
                    entry.value_ptr.documents = try addCount(entry.value_ptr.documents, @intFromBool(prior.terms.len != 0), @intFromBool(next.terms.len != 0));
                    entry.value_ptr.tokens = try addCount(entry.value_ptr.tokens, prior.tokens, next.tokens);
                    entry.value_ptr.sum_doc_freq = try addCount(entry.value_ptr.sum_doc_freq, prior.terms.len, next.terms.len);
                    self.x = 0;
                    self.y = 0;
                    self.phase = .terms;
                },
                .terms => {
                    const prior = if (self.before) |image| image.fields()[self.field] else empty;
                    const next = if (self.after) |image| image.fields()[self.field] else empty;
                    if (self.x == prior.terms.len and self.y == next.terms.len) {
                        self.field += 1;
                        self.phase = .field;
                        return false;
                    }
                    try @import("wimble_kernel").runtime.execution.charge(1);
                    const order: std.math.Order = if (self.x == prior.terms.len) .gt else if (self.y == next.terms.len) .lt else std.mem.order(u8, prior.terms[self.x].text, next.terms[self.y].text);
                    const p = if (order != .gt) prior.terms[self.x].frequency else 0;
                    const n = if (order != .lt) next.terms[self.y].frequency else 0;
                    if (p != n) {
                        const text = if (order != .gt) prior.terms[self.x].text else next.terms[self.y].text;
                        const id = try delta.vocabulary.intern(@intCast(self.field), text);
                        try delta.ensureCounts();
                        const counts = &delta.terms.items(.counts)[id];
                        counts.documents = try addCount(counts.documents, @intFromBool(p != 0), @intFromBool(n != 0));
                        counts.frequency = try addCount(counts.frequency, p, n);
                    }
                    if (order != .gt) self.x += 1;
                    if (order != .lt) self.y += 1;
                },
            }
            return false;
        }
    };
    pub fn add(self: *Delta, before: ?*const doc_stats.DocumentStats, after: ?*const doc_stats.DocumentStats, version: u64) !void {
        var contribution = Contribution{ .before = before, .after = after, .version = version };
        while (!try contribution.advance(self)) {}
    }
};

fn addCount(current: i64, before: u64, after: u64) !i64 {
    const diff = @as(i128, after) - @as(i128, before);
    return std.math.cast(i64, try std.math.add(i128, current, diff)) orelse error.InvalidStatisticsDelta;
}
/// Checked final absolute value; intermediate negative deltas are intentional.
pub fn absolute(current: u64, change: i64) !u64 {
    return std.math.cast(u64, try std.math.add(i128, @intCast(current), change)) orelse error.InvalidStatisticsDelta;
}

test "read statistics delta aggregates shared terms once and keeps earlier roots" {
    const a = std.testing.allocator;
    var schema = @import("wimble_kernel").model.schema.Schema.init(a);
    defer schema.deinit();
    _ = try schema.addField(.{ .name = "text", .type = .text, .analyzer = "whitespace" });
    const binding = try @import("wimble_kernel").index.catalog.native_schema.NativeSchema.copy(a, &schema);
    defer binding.release();
    var summary = try doc_stats.DocumentStats.analyze(a, binding, .{ .fields = &.{.{ .field = 0, .value = .{ .string = "same same" } }} });
    defer summary.deinit();
    var changes = Delta.init(a);
    defer changes.deinit();
    for (0..32) |_| try changes.add(null, &summary, 7);
    try std.testing.expectEqual(@as(usize, 1), changes.terms.len);
    var stats: @import("statistics.zig").Statistics = .{};
    defer stats.deinit();
    try stats.applyDelta(a, &changes);
    try std.testing.expectEqual(@as(u64, 32), stats.documents);
    try std.testing.expectEqual(@as(u64, 32), (try stats.term(a, 0, "same")).documents);
    try std.testing.expectEqual(@as(u64, 64), (try stats.term(a, 0, "same")).frequency);
    var old = try stats.fork();
    defer old.deinit();
    var removal = Delta.init(a);
    defer removal.deinit();
    for (0..31) |_| try removal.add(&summary, null, 9);
    try removal.add(&summary, &summary, 10);
    try stats.applyDelta(a, &removal);
    try std.testing.expectEqual(@as(u64, 1), stats.documents);
    try std.testing.expectEqual(@as(u64, 10), stats.version);
    try std.testing.expectEqual(@as(u64, 1), (try stats.term(a, 0, "same")).documents);
    try std.testing.expectEqual(@as(u64, 32), (try old.term(a, 0, "same")).documents);
}

test "statistics contribution resumes allocation refusal without duplicate counts" {
    const a = std.testing.allocator;
    var schema = @import("wimble_kernel").model.schema.Schema.init(a);
    defer schema.deinit();
    _ = try schema.addField(.{ .name = "text", .type = .text, .analyzer = "whitespace" });
    const binding = try @import("wimble_kernel").index.catalog.native_schema.NativeSchema.copy(a, &schema);
    defer binding.release();
    var summary = try doc_stats.DocumentStats.analyze(a, binding, .{ .fields = &.{.{ .field = 0, .value = .{ .string = "alpha alpha beta" } }} });
    defer summary.deinit();
    var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    var changes = Delta.init(failing.allocator());
    defer changes.deinit();
    var contribution = Delta.Contribution{ .before = null, .after = &summary, .version = 7 };
    try std.testing.expect(!try contribution.advance(&changes));
    try std.testing.expectError(error.OutOfMemory, contribution.advance(&changes));
    failing.fail_index = std.math.maxInt(usize);
    try std.testing.expect(!try contribution.advance(&changes));
    failing.fail_index = failing.alloc_index;
    try std.testing.expectError(error.OutOfMemory, contribution.advance(&changes));
    failing.fail_index = std.math.maxInt(usize);
    while (!try contribution.advance(&changes)) {}
    var stats: @import("statistics.zig").Statistics = .{};
    defer stats.deinit();
    try stats.applyDelta(a, &changes);
    try std.testing.expectEqual(@as(u64, 1), stats.documents);
    try std.testing.expectEqual(@as(u64, 1), (try stats.field(0)).documents);
    try std.testing.expectEqual(@as(u64, 3), (try stats.field(0)).tokens);
    try std.testing.expectEqual(@as(u64, 2), (try stats.term(a, 0, "alpha")).frequency);
    try std.testing.expectEqual(@as(u64, 1), (try stats.term(a, 0, "beta")).frequency);
}

test "statistics seals ordered contributions and resumes a refused tree edit once" {
    const a = std.testing.allocator;
    var schema = @import("wimble_kernel").model.schema.Schema.init(a);
    defer schema.deinit();
    _ = try schema.addField(.{ .name = "text", .type = .text, .analyzer = "whitespace" });
    const binding = try @import("wimble_kernel").index.catalog.native_schema.NativeSchema.copy(a, &schema);
    defer binding.release();
    var summary = try doc_stats.DocumentStats.analyze(a, binding, .{ .fields = &.{.{ .field = 0, .value = .{ .string = "zulu alpha middle alpha" } }} });
    defer summary.deinit();
    var changes = Delta.init(a);
    defer changes.deinit();
    try changes.add(null, &summary, 7);
    const Statistics = @import("statistics.zig").Statistics;
    var cursor = Statistics.Apply.init(&changes);
    try std.testing.expect(changes.sealed);
    try std.testing.expectEqualStrings("alpha", changes.sortedTerm(0).key.text());
    try std.testing.expectEqualStrings("middle", changes.sortedTerm(1).key.text());
    try std.testing.expectEqualStrings("zulu", changes.sortedTerm(2).key.text());
    try std.testing.expectError(error.StatisticsDeltaSealed, changes.add(null, &summary, 9));
    var stats: Statistics = .{};
    defer stats.deinit();
    while (cursor.phase != .terms) _ = try cursor.advance(&stats, a);
    var failing = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    try std.testing.expectError(error.OutOfMemory, cursor.advance(&stats, failing.allocator()));
    while (!try cursor.advance(&stats, a)) {}
    try std.testing.expectEqual(@as(u64, 1), stats.documents);
    try std.testing.expectEqual(@as(u64, 2), (try stats.term(a, 0, "alpha")).frequency);
    try std.testing.expectEqual(@as(u64, 1), (try stats.term(a, 0, "middle")).frequency);
    try std.testing.expectEqual(@as(u64, 1), (try stats.term(a, 0, "zulu")).frequency);
    try std.testing.expectEqual(@as(u64, 7), stats.version);
}
