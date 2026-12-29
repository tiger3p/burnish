//! JSON files are an application input/output notation. Only the SDK's native
//! typed protocol crosses the server connection; no HTTP adapter is involved.
const std = @import("std");
const sdk = @import("../client.zig");
const import_mod = @import("import.zig");
const client_config = @import("client_config.zig");

pub fn run(a: std.mem.Allocator, io: std.Io, args: []const []const u8, out: *std.Io.Writer) !void {
    if (args.len < 3) return error.Usage;
    var conn = try client_config.ConnectedClient.open(a, io, args[0], null);
    defer conn.close();
    const client = conn.client;
    if (std.mem.eql(u8, args[1], "import")) {
        return import_mod.runImport(a, io, client, conn.input_bytes, conn.response_bytes, conn.deadline_ns, args[2..], out);
    }
    const is_search = std.mem.eql(u8, args[1], "search");
    var request: ?*sdk.Request = null;
    defer if (request) |owned| owned.release();
    if (is_search) {
        if (args.len != 3) return error.Usage;
        const query_bytes = try client_config.readFileBounded(a, io, args[2], conn.input_bytes);
        defer a.free(query_bytes);
        var diag: sdk.dsl.Diagnostic = .{};
        var sb = sdk.dsl.parseSearchRequestWithDiag(a, query_bytes, &diag) catch |err| {
            if (diag.has_error) {
                try out.writeAll("{\"error\":");
                try sdk.json_fmt.writeJsonString(out, @errorName(err));
                try out.writeAll(",\"path\":");
                try sdk.json_fmt.writeJsonString(out, diag.path());
                try out.writeAll(",\"detail\":");
                try sdk.json_fmt.writeJsonString(out, diag.message());
                try out.writeAll("}\n");
            }
            return err;
        };
        defer sb.deinit();
        request = try sb.buildRequest(client.environment(), conn.input_bytes);
    } else {
        const operation: sdk.protocol.types.Operation = if (std.mem.eql(u8, args[1], "put")) .put else if (std.mem.eql(u8, args[1], "patch")) .patch else if (std.mem.eql(u8, args[1], "delete")) .delete else return error.Usage;
        const positional: usize = if (operation == .delete) 5 else 6;
        if (args.len < positional) return error.Usage;
        var header = sdk.protocol.types.MutationHeader{ .domain = try client.domain(), .operation = operation, .key = .{ .kind = args[2], .key = args[3] } };
        var at = positional;
        while (at < args.len) : (at += 2) {
            if (at + 1 == args.len) return error.Usage;
            if (std.mem.eql(u8, args[at], "--revision")) {
                header.revision = sdk.json_fmt.decodeHexFixed(32, args[at + 1]) catch return error.InvalidCondition;
            } else if (std.mem.eql(u8, args[at], "--incarnation")) {
                header.incarnation = sdk.json_fmt.decodeHexFixed(32, args[at + 1]) catch return error.InvalidCondition;
            } else if (std.mem.eql(u8, args[at], "--schema")) {
                header.schema_constraint = sdk.json_fmt.decodeHexFixed(32, args[at + 1]) catch return error.InvalidCondition;
            } else if (std.mem.eql(u8, args[at], "--existence")) {
                header.existence = std.meta.stringToEnum(sdk.protocol.types.Existence, args[at + 1]) orelse return error.Usage;
            } else return error.Usage;
        }
        const body_bytes = if (operation != .delete) try client_config.readFileBounded(a, io, args[5], conn.input_bytes) else null;
        defer if (body_bytes) |body| a.free(body);
        const nodes = if (body_bytes) |body| try std.math.add(usize, body.len, 1) else 1;
        const limits = sdk.protocol.values.Limits{ .nodes = nodes, .depth = sdk.protocol.json.max_json_depth };
        var document: ?sdk.protocol.json.Document = if (body_bytes) |body| try sdk.protocol.json.Document.parse(a, body, limits) else null;
        defer if (document) |*body| body.deinit();
        request = try sdk.Request.mutation(client.environment(), header, args[4], if (document) |*body| &body.value else null, conn.input_bytes, limits);
    }
    const completion = try client.callSyncCompletion(&request, try conn.callOptions(io));
    switch (completion) {
        .transport => |failure| {
            try std.json.Stringify.value(.{ .transport = .{ .cause = @errorName(failure.cause), .outcome_unknown = failure.outcome_unknown } }, .{}, out);
            try out.writeByte('\n');
            return error.RemoteTransportFailure;
        },
        .result => |result| {
            defer result.release();
            switch (result.value()) {
                .search => |sr| try sdk.result_json.writeSearchResult(out, sr),
                else => {
                    try std.json.Stringify.value(result.value(), .{}, out);
                    try out.writeByte('\n');
                },
            }
            switch (result.value()) {
                .failure => return error.RemoteObservationFailure,
                .mutation => |value| if (value == .rejected) return error.ConditionFailed,
                else => {},
            }
        },
    }
}

test "ZS-360: examples/product fixtures parse strictly against production DSL, JSON, and YAML loaders" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    const yaml_config = @import("yaml_config.zig");

    // 1. examples/product/search.json parses cleanly through Query DSL v2 (`mode: "fresh"`).
    {
        const raw = try client_config.readFileBounded(a, io, "examples/product/search.json", 64 * 1024);
        defer a.free(raw);
        var diag: sdk.dsl.Diagnostic = .{};
        var sb = try sdk.dsl.parseSearchRequestWithDiag(a, raw, &diag);
        defer sb.deinit();
        try std.testing.expect(!diag.has_error);
    }

    // 2. examples/product/put.json and patch.json parse cleanly through canonical wire JSON.
    for ([_][]const u8{ "examples/product/put.json", "examples/product/patch.json" }) |path| {
        const raw = try client_config.readFileBounded(a, io, path, 64 * 1024);
        defer a.free(raw);
        var doc = try sdk.protocol.json.Document.parse(a, raw, .{
            .nodes = raw.len + 1,
            .depth = sdk.protocol.json.max_json_depth,
        });
        defer doc.deinit();
    }

    // 3. examples/product/client.json parses strictly as ClientConfigFile.
    {
        const raw = try client_config.readFileBounded(a, io, "examples/product/client.json", client_config.max_config_bytes);
        defer a.free(raw);
        const parsed = try std.json.parseFromSlice(client_config.ClientConfigFile, a, raw, .{
            .ignore_unknown_fields = false,
            .duplicate_field_behavior = .@"error",
        });
        defer parsed.deinit();
        try std.testing.expect(parsed.value.client.endpoint.port != 0);
    }

    // 4. examples/product/burnish.yaml and node.json load cleanly through yaml_config.
    for ([_][]const u8{ "examples/product/burnish.yaml", "examples/product/node.json" }) |path| {
        var loaded = try yaml_config.loadFromFileAndEnv(a, io, path, yaml_config.EnvLookup.empty());
        defer loaded.deinit();
    }
}
