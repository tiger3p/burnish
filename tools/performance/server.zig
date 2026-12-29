//! Explicit evaluation embedding. Only pure fixture callbacks differ from the
//! ordinary CLI; transport, Node, executors, storage and diagnostics are shared.
const std = @import("std");
const host = @import("native_host").server_host;
const bindings = host.query_providers;
fn similarity(_: []const u8, input: bindings.SimilarityInputs) f32 {
    return input.frequency + @as(f32, @floatFromInt(input.terms[0].doc_freq)) / @as(f32, @floatFromInt(input.documents + 1));
}
fn retain(_: ?*anyopaque) void {}
fn release(_: ?*anyopaque) void {}
fn score(_: ?*anyopaque, _: []const u8, _: []const u8, rows: []const bindings.ModelRow, out: []f32, control: bindings.ModelControl) !void {
    for (rows, out) |row, *value| {
        try control.check();
        if (row.values.len != 3 or row.values[0] != .scalar or row.values[0].scalar == null or row.values[1] != .text or row.values[1].text.len != 1 or row.values[2] != .vector or row.values[2].vector == null or row.values[2].vector.? != .dense) return error.InvalidModelFixture;
        const price = row.values[0].scalar.?.signed;
        value.* = row.score + @as(f32, @floatFromInt(price)) / 100000 + row.values[2].vector.?.dense[0];
    }
}
pub fn main(init: std.process.Init) !void {
    const a = std.heap.smp_allocator;
    const args = try init.minimal.args.toSlice(a);
    defer a.free(args);
    var buffer: [16 * 1024]u8 = undefined;
    var writer = std.Io.File.Writer.init(.stdout(), init.io, &buffer);
    if (args.len == 2 and std.mem.eql(u8, args[1], "build-info")) {
        try host.writeBuildInfo(&writer.interface);
        try writer.interface.flush();
        return;
    }
    if (args.len < 3 or !std.mem.eql(u8, args[1], "serve")) return error.Usage;
    try host.runWithProviders(a, init.io, args[2..], &.{}, .{ .similarities = &.{.{ .name = "fixture-live", .version = 1, .requires_ttf = true, .requires_collection_stats = true, .score = similarity }}, .models = &.{.{ .name = "fixture-price", .version = 1, .retain = retain, .release = release, .score = score }} }, &writer.interface, .stdout());
    try writer.interface.flush();
}
