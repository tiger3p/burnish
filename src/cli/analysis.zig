//! One command's optional native analysis binding. No dictionary work occurs
//! unless the caller selects Korean before the command name.
const std = @import("std");
const zs = @import("wimble_kernel").root;
const A = std.mem.Allocator;

pub const Binding = struct {
    handle: ?zs.korean.Handle = null,
    descriptor: [1]zs.analysis.Provider = undefined,
    remaining: []const []const u8,

    pub fn init(a: A, io: std.Io, args: []const []const u8) !Binding {
        var selected = false;
        var path: ?[]const u8 = null;
        var policy: ?std.json.Parsed(zs.korean.Options) = null;
        defer if (policy) |*parsed| parsed.deinit();
        var users: std.ArrayList([]const u8) = .empty;
        defer users.deinit(a);
        var maximum: usize = 512 * 1024 * 1024;
        var position: usize = 0;
        while (position < args.len) {
            const option = args[position];
            if (std.mem.eql(u8, option, "--korean")) {
                if (selected) return error.Usage;
                selected = true;
                position += 1;
            } else if (std.mem.eql(u8, option, "--korean-dictionary")) {
                if (selected or position + 1 == args.len) return error.Usage;
                selected = true;
                path = args[position + 1];
                position += 2;
            } else if (std.mem.eql(u8, option, "--korean-options")) {
                if (policy != null or position + 1 == args.len) return error.Usage;
                policy = try std.json.parseFromSlice(zs.korean.Options, a, args[position + 1], .{});
                position += 2;
            } else if (std.mem.eql(u8, option, "--korean-user")) {
                if (position + 1 == args.len) return error.Usage;
                try users.append(a, args[position + 1]);
                position += 2;
            } else if (std.mem.eql(u8, option, "--korean-max-asset-bytes")) {
                if (position + 1 == args.len) return error.Usage;
                maximum = std.fmt.parseInt(usize, args[position + 1], 10) catch return error.Usage;
                position += 2;
            } else break;
        }
        if (!selected) {
            if (policy != null or users.items.len != 0 or maximum != 512 * 1024 * 1024) return error.Usage;
            return .{ .remaining = args[position..] };
        }
        const default_path = if (path == null) try installedDirectory(a, io) else null;
        defer if (default_path) |owned| a.free(owned);
        var handle = try zs.korean.Handle.open(a, io, path orelse default_path.?, .{
            .analysis = if (policy) |parsed| parsed.value else .{},
            .users = users.items,
            .max_asset_bytes = maximum,
        });
        errdefer handle.deinit();
        return .{ .handle = handle, .descriptor = .{handle.provider()}, .remaining = args[position..] };
    }
    pub fn providers(self: *const Binding) []const zs.analysis.Provider {
        return self.descriptor[0..if (self.handle != null) @as(usize, 1) else 0];
    }
    pub fn deinit(self: *Binding) void {
        if (self.handle) |*handle| handle.deinit();
        self.* = undefined;
    }
};
fn installedDirectory(a: A, io: std.Io) ![]u8 {
    const executable = try std.process.executablePathAlloc(io, a);
    defer a.free(executable);
    return std.fs.path.join(a, &.{ std.fs.path.dirname(executable) orelse ".", "..", "share", "burnish", "korean" });
}

test "CLI analysis leaves command positional arguments intact and rejects incomplete options" {
    const a = std.testing.allocator;
    var binding = try Binding.init(a, std.testing.io, &.{ "search", "index", "--korean", "--korean-options" });
    defer binding.deinit();
    try std.testing.expectEqual(@as(usize, 0), binding.providers().len);
    try std.testing.expectEqual(@as(usize, 4), binding.remaining.len);
    try std.testing.expectEqualStrings("--korean", binding.remaining[2]);
    try std.testing.expectError(error.Usage, Binding.init(a, std.testing.io, &.{"--korean-dictionary"}));
    try std.testing.expectError(error.Usage, Binding.init(a, std.testing.io, &.{ "--korean-options", "{}", "search" }));
    try std.testing.expectError(error.Usage, Binding.init(a, std.testing.io, &.{ "--korean", "--korean-dictionary", "dictionary" }));
}
