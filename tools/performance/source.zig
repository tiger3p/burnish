//! Bounded file source for reproducible public SDK inputs. JSON is an offline
//! fixture format; requests leave this module as owned native SDK messages.
const std = @import("std");
const sdk = @import("burnish_client");
/// A mutation body in one complete fixture line. The SDK owns the decoded
/// document. Until then the bytes share the input record's lifetime.
pub const Body = struct {
    json: []const u8,

    pub fn jsonParse(a: std.mem.Allocator, scanner: *std.json.Scanner, options: std.json.ParseOptions) !Body {
        _ = try scanner.peekNextTokenType();
        const start = scanner.cursor;
        try scanner.skipValue();
        const json = scanner.input[start..scanner.cursor];
        return .{ .json = if (options.allocate == .alloc_always) try a.dupe(u8, json) else json };
    }

    pub fn jsonStringify(self: Body, writer: *std.json.Stringify) !void {
        try writer.print("{s}", .{self.json});
    }

    fn decode(self: Body, a: std.mem.Allocator, limit: usize) !sdk.protocol.json.Document {
        var document = try sdk.protocol.json.Document.parse(a, self.json, .{ .nodes = limit, .depth = limit });
        errdefer document.deinit();
        try restoreBinary(document.arena.allocator(), &document.value);
        return document;
    }
};
pub const Record = struct {
    family: []const u8,
    mutation: ?struct {
        operation: sdk.protocol.types.Operation,
        key: sdk.protocol.types.EntityKey,
        identity: []const u8,
        existence: sdk.protocol.types.Existence = .any,
        incarnation: ?[32]u8 = null,
        revision: ?[32]u8 = null,
        body: ?Body = null,
    } = null,
    search: ?sdk.protocol.types.Search = null,
};
pub const Source = struct {
    allocator: std.mem.Allocator,
    file: std.Io.File,
    buffer: []u8,
    reader: std.Io.File.Reader,
    ordinal: usize = 0,
    pub fn open(a: std.mem.Allocator, io: std.Io, path: []const u8, line_bytes: usize) !Source {
        const file = try std.Io.Dir.cwd().openFile(io, path, .{});
        errdefer file.close(io);
        const buffer = try a.alloc(u8, line_bytes);
        return .{ .allocator = a, .file = file, .buffer = buffer, .reader = file.reader(io, buffer) };
    }
    pub fn next(self: *Source) !std.json.Parsed(Record) {
        const line = try self.reader.interface.takeDelimiter('\n') orelse return error.WorkloadInputEnded;
        const record = try std.json.parseFromSlice(Record, self.allocator, line, .{ .parse_numbers = false });
        errdefer record.deinit();
        if ((record.value.mutation == null) == (record.value.search == null) or record.value.family.len == 0) return error.InvalidWorkloadRecord;
        self.ordinal += 1;
        return record;
    }
    pub fn finish(self: *Source) !void {
        if (try self.reader.interface.takeDelimiter('\n') != null) return error.ExcessWorkloadInput;
    }
    pub fn close(self: *Source, io: std.Io) void {
        self.file.close(io);
        self.allocator.free(self.buffer);
    }
};
pub fn prepare(client: *sdk.Client, record: Record, input_bytes: usize) !*sdk.Request {
    if (record.search) |query| return sdk.Request.search(client.environment(), query, input_bytes);
    const m = record.mutation.?;
    const a = client.environment().allocator;
    var document: ?sdk.protocol.json.Document = if (m.body) |body| try body.decode(a, input_bytes) else null;
    defer if (document) |*d| d.deinit();
    return sdk.Request.mutation(client.environment(), .{ .domain = try client.domain(), .operation = m.operation, .key = m.key, .existence = m.existence, .incarnation = m.incarnation, .revision = m.revision }, m.identity, if (document) |*d| &d.value else null, input_bytes, .{ .nodes = input_bytes, .depth = input_bytes });
}

// Binary fixture leaves are explicit; ordinary arrays remain ordinary arrays.
fn restoreBinary(a: std.mem.Allocator, root: *sdk.protocol.values.Value) !void {
    var stack: std.ArrayList(*sdk.protocol.values.Value) = .empty;
    defer stack.deinit(a);
    try stack.append(a, root);
    while (stack.pop()) |value| switch (value.*) {
        .object => |object| {
            if (object.entries.len == 1 and std.mem.eql(u8, object.entries[0].key, "$bytes")) {
                const list = object.entries[0].value;
                if (list != .array) return error.InvalidFixtureBytes;
                const bytes = try a.alloc(u8, list.array.items.len);
                for (bytes, list.array.items) |*byte, input| {
                    if (input != .decimal) return error.InvalidFixtureBytes;
                    byte.* = try std.fmt.parseInt(u8, try input.decimal.integerBytes(a, 3), 10);
                }
                value.* = .{ .binary = bytes };
            } else for (@constCast(object.entries)) |*entry| try stack.append(a, &entry.value);
        },
        .array => |array| for (@constCast(array.items)) |*item| try stack.append(a, item),
        else => {},
    };
}

/// One typed ingest item. It owns only parsing storage, never an online Request
/// or source Work. The page serializer consumes this borrow before deinit.
pub const Item = struct {
    allocator: std.mem.Allocator,
    key_bytes: []u8,
    document: ?sdk.protocol.json.Document,
    input: sdk.Request.MutationInput,
    pub fn create(a: std.mem.Allocator, domain: [16]u8, record: Record, limit: usize) !Item {
        const m = record.mutation orelse return error.ExpectedIngestMutation;
        const key = try std.mem.concat(a, u8, &.{ m.key.kind, m.key.key });
        errdefer a.free(key);
        const document = if (m.body) |body| try body.decode(a, limit) else null;
        return .{
            .allocator = a,
            .key_bytes = key,
            .document = document,
            .input = .{ .header = .{ .domain = domain, .operation = m.operation, .key = .{ .kind = key[0..m.key.kind.len], .key = key[m.key.kind.len..] }, .existence = m.existence, .incarnation = m.incarnation, .revision = m.revision } },
        };
    }
    pub fn typed(self: *const Item) sdk.Request.MutationInput {
        var result = self.input;
        result.body = if (self.document) |*d| &d.value else null;
        return result;
    }
    pub fn deinit(self: *Item) void {
        if (self.document) |*d| d.deinit();
        self.allocator.free(self.key_bytes);
        self.* = undefined;
    }
};

/// A single producer fills byte-bounded SDK pages in file order. The only
/// item retained between fills is the first one that did not fit.
pub const Pages = struct {
    input: *Source,
    domain: [16]u8,
    end: u64,
    pending: ?Item = null,

    pub fn deinit(self: *Pages) void {
        if (self.pending) |*item| item.deinit();
    }

    pub fn fill(self: *Pages, page: *sdk.IngestPage) !bool {
        page.clear();
        while (self.pending != null or self.input.ordinal < self.end) {
            var item = if (self.pending) |owned| take: {
                self.pending = null;
                break :take owned;
            } else take: {
                const row = try self.input.next();
                defer row.deinit();
                break :take try Item.create(page.environment().allocator, self.domain, row.value, page.inputLimit());
            };
            const fits = page.append(item.typed()) catch |err| {
                item.deinit();
                return err;
            };
            if (!fits) {
                self.pending = item;
                if (page.count() == 0) return error.ItemTooLarge;
                break;
            }
            item.deinit();
        }
        return page.count() != 0;
    }
};

/// Parallel ordered page producer for negotiated bulk ingest. Worker threads
/// claim sequential ~512 KiB raw JSONL chunks under `read_mutex`, parse JSON
/// and pre-encode each item's exact wire bytes independently using thread-local
/// reusable arenas (zero contention on the client's bounded environment heap),
/// and publish ordered encoded chunks to the main thread which packs full
/// byte-bounded `sdk.IngestPage`s identically to `Pages.fill`.
pub const ParallelPages = struct {
    const ring_capacity: usize = 12;
    const chunk_target_bytes: usize = 512 << 10;
    const max_workers: usize = 3;

    const Chunk = struct {
        bytes: std.ArrayList(u8) = .empty,
        ends: std.ArrayList(usize) = .empty,

        fn deinit(self: *Chunk, a: std.mem.Allocator) void {
            self.bytes.deinit(a);
            self.ends.deinit(a);
            self.* = .{};
        }
    };

    const Slot = struct {
        state: enum { empty, active, ready } = .empty,
        chunk: Chunk = .{},
    };

    allocator: std.mem.Allocator,
    io: std.Io,
    input: *Source,
    domain: [16]u8,
    end: u64,
    input_limit: usize,
    limits: sdk.protocol.values.Limits,

    read_mutex: std.Io.Mutex = .init,
    mutex: std.Io.Mutex = .init,
    cond: std.Io.Condition = .init,
    slots: [ring_capacity]Slot = @splat(.{}),
    next_read_seq: u64 = 0,
    next_emit_seq: u64 = 0,
    eof: bool = false,
    closed: bool = false,
    failed: ?anyerror = null,

    threads: []std.Thread = &.{},
    current: Chunk = .{},
    current_index: usize = 0,
    current_offset: usize = 0,

    pub fn create(
        a: std.mem.Allocator,
        io: std.Io,
        input: *Source,
        domain: [16]u8,
        end: u64,
        input_limit: usize,
        limits: sdk.protocol.values.Limits,
    ) !*ParallelPages {
        const self = try a.create(ParallelPages);
        errdefer a.destroy(self);
        const cpu_count = std.Thread.getCpuCount() catch max_workers;
        const worker_count = @max(@as(usize, 1), @min(max_workers, cpu_count));
        const threads = try a.alloc(std.Thread, worker_count);
        errdefer a.free(threads);
        self.* = .{
            .allocator = a,
            .io = io,
            .input = input,
            .domain = domain,
            .end = end,
            .input_limit = input_limit,
            .limits = limits,
            .threads = threads,
        };
        var started: usize = 0;
        errdefer {
            self.mutex.lockUncancelable(self.io);
            self.closed = true;
            self.cond.broadcast(self.io);
            self.mutex.unlock(self.io);
            for (threads[0..started]) |t| t.join();
            self.freePending();
        }
        for (threads) |*t| {
            t.* = try std.Thread.spawn(.{}, workerMain, .{self});
            started += 1;
        }
        return self;
    }

    pub fn destroy(self: *ParallelPages) void {
        self.mutex.lockUncancelable(self.io);
        self.closed = true;
        self.cond.broadcast(self.io);
        self.mutex.unlock(self.io);
        for (self.threads) |t| t.join();
        self.freePending();
        self.allocator.free(self.threads);
        self.allocator.destroy(self);
    }

    fn freePending(self: *ParallelPages) void {
        self.current.deinit(self.allocator);
        for (&self.slots) |*slot| slot.chunk.deinit(self.allocator);
    }

    /// Packs the next full byte-bounded `sdk.IngestPage` in exact file order,
    /// matching `Pages.fill` boundaries bit-for-bit.
    pub fn fill(self: *ParallelPages, page: *sdk.IngestPage) !bool {
        page.clear();
        while (true) {
            if (self.current_index < self.current.ends.items.len) {
                const item_end = self.current.ends.items[self.current_index];
                const item_bytes = self.current.bytes.items[self.current_offset..item_end];
                if (!try page.appendEncoded(item_bytes)) {
                    if (page.count() == 0) return error.ItemTooLarge;
                    break;
                }
                self.current_offset = item_end;
                self.current_index += 1;
                if (self.current_index == self.current.ends.items.len) {
                    self.current.deinit(self.allocator);
                    self.current_index = 0;
                    self.current_offset = 0;
                }
                continue;
            }
            self.mutex.lockUncancelable(self.io);
            while (true) {
                if (self.failed) |err| {
                    self.mutex.unlock(self.io);
                    return err;
                }
                if (self.next_emit_seq < self.next_read_seq) {
                    const slot = &self.slots[self.next_emit_seq % ring_capacity];
                    if (slot.state == .ready) {
                        self.current = slot.chunk;
                        slot.chunk = .{};
                        slot.state = .empty;
                        self.current_index = 0;
                        self.current_offset = 0;
                        self.next_emit_seq += 1;
                        self.cond.broadcast(self.io);
                        self.mutex.unlock(self.io);
                        break;
                    }
                } else if (self.eof) {
                    self.mutex.unlock(self.io);
                    return page.count() != 0;
                }
                self.cond.waitUncancelable(self.io, &self.mutex);
            }
        }
        return page.count() != 0;
    }

    fn workerMain(self: *ParallelPages) void {
        var raw_buf: std.ArrayList(u8) = .empty;
        defer raw_buf.deinit(self.allocator);
        var line_ends: std.ArrayList(usize) = .empty;
        defer line_ends.deinit(self.allocator);
        var arena = std.heap.ArenaAllocator.init(self.allocator);
        defer arena.deinit();

        while (true) {
            raw_buf.clearRetainingCapacity();
            line_ends.clearRetainingCapacity();

            self.read_mutex.lockUncancelable(self.io);
            self.mutex.lockUncancelable(self.io);
            while (!self.closed and self.failed == null and !self.eof and (self.next_read_seq - self.next_emit_seq >= ring_capacity)) {
                self.cond.waitUncancelable(self.io, &self.mutex);
            }
            if (self.closed or self.failed != null or self.eof) {
                self.mutex.unlock(self.io);
                self.read_mutex.unlock(self.io);
                return;
            }
            if (self.input.ordinal >= self.end) {
                self.eof = true;
                self.cond.broadcast(self.io);
                self.mutex.unlock(self.io);
                self.read_mutex.unlock(self.io);
                return;
            }
            const seq = self.next_read_seq;
            self.next_read_seq += 1;
            const slot = &self.slots[seq % ring_capacity];
            slot.state = .active;
            self.mutex.unlock(self.io);

            const read_err: ?anyerror = read_blk: {
                while (self.input.ordinal < self.end and (raw_buf.items.len < chunk_target_bytes or line_ends.items.len == 0)) {
                    const line = self.input.reader.interface.takeDelimiter('\n') catch |err| break :read_blk err;
                    const slice = line orelse break :read_blk error.WorkloadInputEnded;
                    raw_buf.appendSlice(self.allocator, slice) catch |err| break :read_blk err;
                    line_ends.append(self.allocator, raw_buf.items.len) catch |err| break :read_blk err;
                    self.input.ordinal += 1;
                }
                break :read_blk null;
            };
            const reached_end = read_err == null and self.input.ordinal >= self.end;
            self.read_mutex.unlock(self.io);

            if (read_err) |err| {
                self.fail(err);
                return;
            }
            if (reached_end) {
                self.mutex.lockUncancelable(self.io);
                self.eof = true;
                self.cond.broadcast(self.io);
                self.mutex.unlock(self.io);
            }

            var chunk: Chunk = .{};
            self.encodeChunk(&arena, raw_buf.items, line_ends.items, &chunk) catch |err| {
                chunk.deinit(self.allocator);
                self.fail(err);
                return;
            };

            self.mutex.lockUncancelable(self.io);
            if (self.closed or self.failed != null) {
                self.mutex.unlock(self.io);
                chunk.deinit(self.allocator);
                return;
            }
            slot.chunk = chunk;
            slot.state = .ready;
            self.cond.broadcast(self.io);
            self.mutex.unlock(self.io);
        }
    }

    fn encodeChunk(
        self: *ParallelPages,
        arena: *std.heap.ArenaAllocator,
        raw: []const u8,
        ends: []const usize,
        out: *Chunk,
    ) !void {
        try out.bytes.ensureTotalCapacity(self.allocator, raw.len);
        try out.ends.ensureTotalCapacity(self.allocator, ends.len);
        var start: usize = 0;
        for (ends) |end_pos| {
            const line = raw[start..end_pos];
            start = end_pos;
            _ = arena.reset(.retain_capacity);
            const scratch = arena.allocator();
            const record = try std.json.parseFromSliceLeaky(Record, scratch, line, .{ .parse_numbers = false });
            if ((record.mutation == null) == (record.search == null) or record.family.len == 0) return error.InvalidWorkloadRecord;
            const m = record.mutation orelse return error.ExpectedIngestMutation;
            var doc: ?sdk.protocol.json.Document = if (m.body) |body| try body.decode(scratch, self.input_limit) else null;
            defer if (doc) |*d| d.deinit();
            const mutation_input = sdk.Request.MutationInput{
                .header = .{
                    .domain = self.domain,
                    .operation = m.operation,
                    .key = m.key,
                    .existence = m.existence,
                    .incarnation = m.incarnation,
                    .revision = m.revision,
                },
                .body = if (doc) |*d| &d.value else null,
            };
            _ = try sdk.IngestPage.encodeItem(self.allocator, mutation_input, self.limits, &out.bytes);
            try out.ends.append(self.allocator, out.bytes.items.len);
        }
    }

    fn fail(self: *ParallelPages, err: anyerror) void {
        self.mutex.lockUncancelable(self.io);
        if (self.failed == null) self.failed = err;
        self.cond.broadcast(self.io);
        self.mutex.unlock(self.io);
    }
};

test "fixture body retains exactly one value and SDK owns the decoded bytes" {
    const a = std.testing.allocator;
    const Payload = struct { before: u32, body: Body, after: u32 };
    const raw = "[1e+21, {\"$bytes\":[0,255]}, \"a\\\"}b\"]";
    const line = try a.dupe(u8, "{\"before\":1, \"body\" : " ++ raw ++ ", \"after\":2}");
    defer a.free(line);
    const parsed = try std.json.parseFromSlice(Payload, a, line, .{ .allocate = .alloc_always });
    defer parsed.deinit();
    @memset(line, 0);
    try std.testing.expectEqualStrings(raw, parsed.value.body.json);
    try std.testing.expectEqual(@as(u32, 2), parsed.value.after);
    const saved = try std.json.Stringify.valueAlloc(a, parsed.value.body, .{});
    defer a.free(saved);
    try std.testing.expectEqualStrings(raw, saved);
    var document = try parsed.value.body.decode(a, 32);
    defer document.deinit();
    const items = document.value.array.items;
    try std.testing.expectEqualStrings("21", items[0].decimal.exponent);
    try std.testing.expectEqualSlices(u8, &.{ 0, 255 }, items[1].binary);
    try std.testing.expectEqualStrings("a\"}b", items[2].string);
    try std.testing.expectError(error.DuplicateField, (Body{ .json = "{\"x\":1,\"x\":2}" }).decode(a, 32));
}

test "fixture ingest item owns the key after the row is released" {
    const a = std.testing.allocator;
    for ([_]?Body{ null, .{ .json = "\"article\"" } }) |body| {
        var key = "kindid".*;
        const row = Record{ .family = "seed", .mutation = .{
            .operation = .put,
            .key = .{ .kind = key[0..4], .key = key[4..] },
            .identity = "seed-item",
            .body = body,
        } };
        var item = try Item.create(a, @splat(1), row, 32);
        defer item.deinit();
        @memset(&key, 0);
        const input = item.typed();
        try std.testing.expectEqualStrings("kind", input.header.key.kind);
        try std.testing.expectEqualStrings("id", input.header.key.key);
        if (body != null) {
            try std.testing.expectEqualStrings("article", input.body.?.string);
        } else try std.testing.expect(input.body == null);
    }
    const invalid = Record{ .family = "seed", .mutation = .{
        .operation = .put,
        .key = .{ .kind = "kind", .key = "id" },
        .identity = "seed-item",
        .body = .{ .json = "{\"$bytes\":false}" },
    } };
    try std.testing.expectError(error.InvalidFixtureBytes, Item.create(a, @splat(1), invalid, 32));
}
