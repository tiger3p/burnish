const std = @import("std");
const Environment = @import("../../runtime/environment.zig").Environment;
const Budget = @import("../../runtime/budget.zig").Budget;
const Account = @import("account.zig").Account;
const Lane = @import("lane.zig").Lane;
const DocumentInput = @import("lane.zig").DocumentInput;
const Image = @import("image.zig").Image;
const Schema = @import("../source/schema.zig").Schema;
const model = @import("wimble_kernel").model.schema;
const a = std.testing.allocator;

fn parseTestBody(alloc: std.mem.Allocator, json_str: []const u8) !*@import("../source/input_digest.zig").PreparedBody {
    const json_mod = @import("../../protocol/client/json.zig");
    const val_mod = @import("../../protocol/client/value.zig");
    const bytes_mod = @import("../../protocol/client/bytes.zig");
    const lim = val_mod.Limits{ .nodes = json_str.len + 16, .depth = 16 };
    var doc = try json_mod.Document.parse(alloc, json_str, lim);
    defer doc.deinit();
    var w = bytes_mod.Writer{};
    try val_mod.write(alloc, &w, &doc.value, lim);
    const raw = try alloc.alloc(u8, w.offset);
    defer alloc.free(raw);
    var w2 = bytes_mod.Writer{ .bytes = raw };
    try val_mod.write(alloc, &w2, &doc.value, lim);
    return @import("../source/input_digest.zig").PreparedBody.create(alloc, raw);
}

fn makeDocInput(arena: std.mem.Allocator, schema: *Schema, key: []const u8, rows: []const @import("../source/effect.zig").FieldRow) !DocumentInput {
    const doc = try schema.documentFromRows(arena, .{ .kind = schema.kind, .key = key }, rows);
    var bytes: usize = 0;
    for (doc.fields) |f| bytes +|= f.value.inputBytes();
    return .{ .key = .{ .kind = schema.kind, .key = key }, .doc = doc, .input_bytes = bytes };
}

test "native lane handles shared file credit pressure and recovers once credit returns" {
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const parent = try Environment.create(a, std.testing.io, null);
    defer parent.destroy() catch unreachable;
    const env = try Budget.createEnvironment(parent, 64 << 20);
    defer env.destroy() catch unreachable;
    const book = try Account.create(env, .{ .disk = 128 << 20 });
    defer book.release();
    var definition = model.Schema.init(a);
    defer definition.deinit();
    _ = try definition.addField(.{ .name = "body", .type = .text });
    const schema = try Schema.create(env, "menu", &definition, &.{});
    defer schema.release();
    var doc_arena = std.heap.ArenaAllocator.init(env.allocator);
    defer doc_arena.deinit();
    const rows = &.{@import("../source/effect.zig").FieldRow{ .name = "body", .type_tag = "text", .values = &.{"hello world"} }};
    const first = try makeDocInput(doc_arena.allocator(), schema, "one", rows);
    const second = try makeDocInput(doc_arena.allocator(), schema, "two", rows);
    const third = try makeDocInput(doc_arena.allocator(), schema, "three", rows);
    const lane = try Lane.create(env, temporary.dir, 1, @splat(1), schema, .{ .heap = 32 << 20, .disk = 128 << 20, .mapping = 128 << 20 }, book);
    defer lane.destroy() catch unreachable;
    var occupied: ?@import("account.zig").Reservation = try book.reserve(.{ .disk = book.capacity.disk });
    defer @import("account.zig").Reservation.release(&occupied);
    try std.testing.expectError(error.NativeFilePressure, lane.executeDocuments(&.{ first, second, third }));
    @import("account.zig").Reservation.release(&occupied);
    var out = try lane.executeDocuments(&.{ first, second, third });
    defer out.deinit();
    try std.testing.expectEqual(@as(usize, 3), out.seal.addresses().len);
}

test "native lane seals real cohorts keeps part addresses and releases files after old readers" {
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const parent = try Environment.create(a, std.testing.io, null);
    defer parent.destroy() catch unreachable;
    const env = try Budget.createEnvironment(parent, 64 << 20);
    defer env.destroy() catch unreachable;
    const heap = env.allocator;
    const book = try Account.create(env, .{ .disk = 128 << 20 });
    defer book.release();
    var definition = model.Schema.init(a);
    defer definition.deinit();
    _ = try definition.addField(.{ .name = "body", .type = .text });
    _ = try definition.addField(.{ .name = "price", .type = .u64 });
    const schema = try Schema.create(env, "menu", &definition, &.{});
    defer schema.release();
    const lane = try Lane.create(env, temporary.dir, 1, @splat(1), schema, .{ .heap = 16 << 20, .disk = 128 << 20, .mapping = 1 << 20 }, book);
    var lane_alive = true;
    defer if (lane_alive) lane.destroy() catch unreachable;
    const body = try parseTestBody(heap, "{\"fields\":{\"body\":\"hello world\",\"price\":29}}");
    defer body.destroy();
    var prepared = try schema.prepare(heap, .{ .domain = @splat(1), .operation = .put, .key = .{ .kind = "menu", .key = "A" } }, body, false, 1 << 20);
    defer prepared.deinit();
    var doc_arena = std.heap.ArenaAllocator.init(heap);
    defer doc_arena.deinit();
    const first_doc = try makeDocInput(doc_arena.allocator(), schema, "A", prepared.change.replacement.fields);
    var first = blk: {
        const other_heap = try heap.alloc(u8, 20 << 20);
        defer heap.free(other_heap);
        var other_files: ?@import("account.zig").Reservation = try book.reserve(.{ .disk = 2 << 20 });
        defer @import("account.zig").Reservation.release(&other_files);
        try std.testing.expectError(error.NativeCapacity, book.reserve(.{ .disk = book.capacity.disk }));
        var pressure: ?@import("account.zig").Reservation = try book.reserve(.{ .disk = book.capacity.disk - book.disk.load(.acquire) });
        try std.testing.expectError(error.NativeFilePressure, lane.executeDocuments(&.{first_doc}));
        @import("account.zig").Reservation.release(&pressure);
        break :blk try lane.executeDocuments(&.{first_doc});
    };
    defer first.deinit();
    const segment_path = try std.fmt.allocPrint(heap, "{s}/segments", .{first.part.files.name});
    defer heap.free(segment_path);
    var segments = try temporary.dir.openDir(std.testing.io, segment_path, .{ .iterate = true });
    defer segments.close(std.testing.io);
    var files = segments.iterate();
    var output_bytes: u64 = 0;
    while (try files.next(std.testing.io)) |file| output_bytes += (try segments.statFile(std.testing.io, file.name, .{})).size;
    try std.testing.expectEqual(output_bytes, book.disk.load(.acquire));
    try std.testing.expect(book.mapping.load(.acquire) > 0 and book.mapping.load(.acquire) <= output_bytes);
    try std.testing.expect(first.part.files.prepaid == null);
    var image: Image = .{};
    defer image.deinit();
    const address = first.seal.addresses()[0];
    try image.install(heap, first.part, &.{.{ .key = .{ .kind = "menu", .key = "A" }, .layout = address.layout, .doc = address.doc }});
    var old = try image.fork();
    defer old.deinit();
    const row = try @import("wimble_kernel").values.prepared_row.PreparedRow.prepare(heap, schema.native, 1, &.{.{ .field = 1, .value = .{ .u64 = 31 } }});
    defer row.release();
    const charged = book.disk.load(.acquire);
    try image.change(env, .{ .kind = "menu", .key = "A" }, &.{.{ .field = 1, .row = row }}, true);
    try std.testing.expectEqual(charged, book.disk.load(.acquire));
    const located = (try image.locate(heap, .{ .kind = "menu", .key = "A" })).?;
    const prior = (try old.locate(heap, .{ .kind = "menu", .key = "A" })).?;
    var query_arena = std.heap.ArenaAllocator.init(heap);
    defer query_arena.deinit();
    const query = @import("wimble_kernel").query.model.Query{ .root = .{ .range = .{ .field = 1, .min = 31, .max = 31 } } };
    const hits = try located.part.snapshot.reader().search(query_arena.allocator(), query, 10);
    try std.testing.expectEqual(@as(usize, 1), hits.len);
    const previous_hits = try prior.part.snapshot.reader().search(query_arena.allocator(), query, 10);
    try std.testing.expectEqual(@as(usize, 0), previous_hits.len);
    var second = try lane.executeDocuments(&.{first_doc});
    defer second.deinit();
    try std.testing.expect(!std.mem.eql(u8, &first.part.base.fingerprint(), &second.part.base.fingerprint()));
    var next_model = model.Schema.init(a);
    defer next_model.deinit();
    _ = try next_model.addField(.{ .name = "headline", .type = .text });
    var replacement = try Schema.create(env, "menu", &next_model, &.{});
    defer replacement.release();
    const rotation = lane.rotation;
    const retired = lane.exchangeSchema(&replacement);
    try std.testing.expectEqual(schema, replacement);
    try std.testing.expectEqual(rotation, lane.rotation);
    if (retired) |unit| try unit.destroy();
    const new_body = try parseTestBody(heap, "{\"fields\":{\"headline\":\"new definition\"}}");
    defer new_body.destroy();
    var new_prepared = try lane.schema.prepare(heap, .{ .domain = @splat(1), .operation = .put, .key = .{ .kind = "menu", .key = "B" } }, new_body, false, 1 << 20);
    defer new_prepared.deinit();
    const new_doc = try makeDocInput(doc_arena.allocator(), lane.schema, "B", new_prepared.change.replacement.fields);
    var third = try lane.executeDocuments(&.{new_doc});
    defer third.deinit();
    try std.testing.expect(lane.rotation > rotation);
    try std.testing.expect(!std.mem.eql(u8, &first.part.base.fingerprint(), &third.part.base.fingerprint()));
    try lane.destroy();
    lane_alive = false;
    const live_hits = try located.part.snapshot.reader().search(query_arena.allocator(), query, 10);
    try std.testing.expectEqual(@as(usize, 1), live_hits.len);
    try std.testing.expect(book.disk.load(.acquire) != 0);
}

test "native parts from independent lanes with identical doc counts keep distinct ids and reject duplicates" {
    var temporary = std.testing.tmpDir(.{});
    defer temporary.cleanup();
    const parent = try Environment.create(a, std.testing.io, null);
    defer parent.destroy() catch unreachable;
    const env = try Budget.createEnvironment(parent, 64 << 20);
    defer env.destroy() catch unreachable;
    const heap = env.allocator;
    const book = try Account.create(env, .{ .disk = 128 << 20 });
    defer book.release();
    var definition = model.Schema.init(a);
    defer definition.deinit();
    _ = try definition.addField(.{ .name = "body", .type = .text });
    const schema = try Schema.create(env, "menu", &definition, &.{});
    defer schema.release();
    var doc_arena = std.heap.ArenaAllocator.init(heap);
    defer doc_arena.deinit();
    const rows = &.{@import("../source/effect.zig").FieldRow{ .name = "body", .type_tag = "text", .values = &.{"hello world"} }};
    const doc_a = try makeDocInput(doc_arena.allocator(), schema, "A", rows);
    const doc_b = try makeDocInput(doc_arena.allocator(), schema, "B", rows);
    const lane_a = try Lane.create(env, temporary.dir, 1, @splat(1), schema, .{ .heap = 16 << 20, .disk = 128 << 20, .mapping = 16 << 20 }, book);
    defer lane_a.destroy() catch unreachable;
    const lane_b = try Lane.create(env, temporary.dir, 1, @splat(2), schema, .{ .heap = 16 << 20, .disk = 128 << 20, .mapping = 16 << 20 }, book);
    defer lane_b.destroy() catch unreachable;
    var out_a = try lane_a.executeDocuments(&.{doc_a});
    defer out_a.deinit();
    var out_b = try lane_b.executeDocuments(&.{doc_b});
    defer out_b.deinit();
    try std.testing.expect(!std.mem.eql(u8, &out_a.part.id, &out_b.part.id));
    var image: Image = .{};
    defer image.deinit();
    const addr_a = out_a.seal.addresses()[0];
    const addr_b = out_b.seal.addresses()[0];
    try image.install(heap, out_a.part, &.{.{ .key = .{ .kind = "menu", .key = "A" }, .layout = addr_a.layout, .doc = addr_a.doc }});
    try image.install(heap, out_b.part, &.{.{ .key = .{ .kind = "menu", .key = "B" }, .layout = addr_b.layout, .doc = addr_b.doc }});
    try std.testing.expectError(error.DuplicateNativePart, image.install(heap, out_a.part, &.{}));
}

test "ZS-366 Part.rebased sorts relocated rows and deletions across multi-segment compaction" {
    const io = std.testing.io;
    const parent = try Environment.create(a, io, null);
    defer parent.destroy() catch unreachable;
    const env = try Budget.createEnvironment(parent, 64 << 20);
    defer env.destroy() catch unreachable;
    const heap = env.allocator;

    const Files = @import("files.zig").Files;
    const Part = @import("part.zig").Part;
    const Relocation = @import("relocation.zig").Relocation;
    const core = @import("wimble_kernel").root;
    const compact = @import("wimble_kernel").index.checkpoint.compact;
    const NativeBase = @import("wimble_kernel").index.read.native_base.NativeBase;
    const dir_mod = @import("wimble_kernel").index.catalog.directory;
    const PreparedRow = @import("wimble_kernel").values.prepared_row.PreparedRow;

    var definition = model.Schema.init(a);
    defer definition.deinit();
    _ = try definition.addField(.{ .name = "n0", .type = .u64, .fast = true, .indexed = false });
    _ = try definition.addField(.{ .name = "n1", .type = .u64, .fast = true, .indexed = false });
    const schema = try Schema.create(env, "item", &definition, &.{});
    defer schema.release();

    // Build a 2-segment in-memory Core index (`seg 0` = doc "k0", `seg 1` = doc "k1").
    const src_ram = try dir_mod.RamStore.create(a, io);
    defer src_ram.release();
    const dst_ram = try dir_mod.RamStore.create(a, io);
    defer dst_ram.release();
    const src_base: *NativeBase = blk_base: {
        var writer = try core.IndexWriter.createInRam(heap, io, src_ram, schema.native.borrow());
        defer writer.deinit();
        try writer.addDocument(.{ .fields = &.{
            .{ .field = 0, .value = .{ .u64 = 10 } },
            .{ .field = 1, .value = .{ .u64 = 20 } },
            .{ .field = schema.kind_field, .value = .{ .string = "item" } },
            .{ .field = schema.key_field, .value = .{ .binary = "k0" } },
        } });
        try writer.commit();
        try writer.addDocument(.{ .fields = &.{
            .{ .field = 0, .value = .{ .u64 = 30 } },
            .{ .field = 1, .value = .{ .u64 = 40 } },
            .{ .field = schema.kind_field, .value = .{ .string = "item" } },
            .{ .field = schema.key_field, .value = .{ .binary = "k1" } },
        } });
        try writer.commit();
        var rdr = try writer.reader();
        defer rdr.deinit();
        break :blk_base try rdr.native_base.retain();
    };
    defer src_base.release();

    const src_files = try Files.createInMemory(env, "src", try src_ram.retain());
    defer src_files.release() catch unreachable;
    const dst_files = try Files.createInMemory(env, "dst", try dst_ram.retain());
    defer dst_files.release() catch unreachable;

    try std.testing.expectEqual(@as(usize, 2), src_base.layouts().len);

    const part_id: [32]u8 = @splat(0x42);
    const captured = try Part.restore(env, src_files, part_id, src_base, .{ .field = schema.key_field, .namespace = "item" });
    defer captured.release();

    // Compact the 2-segment snapshot into a single 1-segment `output` part!
    var dst_dir = try dir_mod.Directory.fromRam(heap, io, dst_ram);
    defer dst_dir.close();
    const comp = try compact.compactSnapshot(heap, captured.snapshot, .{ .directory = &dst_dir });
    defer comp.destroy();
    const out_part = try captured.compacted(env, dst_files, comp.base(), heap);
    defer out_part.release();

    // Concurrently mutate `field 1` on `seg 0` AND `field 0` on `seg 1` on `captured` -> `current`.
    // In `Part.rebased` iteration order `(seg 0, field 1)` precedes `(seg 1, field 0)`,
    // which after merging both into `new_seg 0` puts `(0, field=1, doc=0)` BEFORE `(0, field=0, doc=1)`!
    // Without sorting in `Part.rebased`, `output.changed` fails with `error.UnsortedUpdates`.
    const row_f1 = try PreparedRow.prepare(heap, schema.native, 1, &.{.{ .field = 1, .value = .{ .u64 = 200 } }});
    defer row_f1.release();
    const row_f0 = try PreparedRow.prepare(heap, schema.native, 0, &.{.{ .field = 0, .value = .{ .u64 = 300 } }});
    defer row_f0.release();
    const current = try captured.changed(env, &.{
        .{ .address = .{ .segment = 0, .doc = 0 }, .field = 1, .row = row_f1 },
        .{ .address = .{ .segment = 1, .doc = 0 }, .field = 0, .row = row_f0 },
    }, &.{
        .{ .address = .{ .segment = 1, .doc = 0 }, .live = false },
    });
    defer current.release();

    const reloc = Relocation{
        .part = part_id,
        .target_part = part_id,
        .before_layouts = captured.base.layouts(),
        .result = comp,
    };
    const rebased = try current.rebased(captured, out_part, reloc);
    defer rebased.release();
    try std.testing.expectEqual(@as(u64, 1), rebased.liveDocuments());
}
