//! Authenticated routing hints. Entries own Result leases, never server authority.
const std = @import("std");
const wire = @import("../protocol/client/root.zig");
const results = @import("result.zig");
pub const Key = struct { kind: []const u8, digest: [32]u8 };
pub const Cache = struct {
    hints: []?Hint,
    cursor: usize = 0,
    projection: ?*results.Result = null,
    connection: [16]u8 = @splat(0),
    const Hint = struct { digest: [32]u8, result: *results.Result };
    pub fn init(a: std.mem.Allocator, capacity: usize) !Cache {
        const hints = try a.alloc(?Hint, capacity);
        @memset(hints, null);
        return .{ .hints = hints };
    }
    pub fn deinit(self: *Cache, a: std.mem.Allocator) void {
        if (self.projection) |r| r.release();
        for (self.hints) |h| if (h) |hint| hint.result.release();
        a.free(self.hints);
    }
    /// Caller holds the Client routing lock; returned endpoint borrows this cache.
    pub fn target(self: *const Cache, key: Key) ?wire.routing.Endpoint {
        for (self.hints) |h| if (h) |hint| {
            if (std.mem.eql(u8, &hint.digest, &key.digest)) return hint.result.value().failure.moved.?.endpoint;
        };
        const projection = self.projection orelse return null;
        const hash = std.mem.readInt(u64, key.digest[0..8], .big);
        for (projection.value().routes.routes) |entry| {
            if (std.mem.eql(u8, key.kind, entry.kind) and hash >= entry.first and hash <= entry.last) {
                return if (entry.destination) |target_node| target_node.endpoint else null;
            }
        }
        return null;
    }
    /// Local routes are bound to a live connection generation, not its address.
    pub fn local(self: *const Cache, key: Key, generation: [16]u8) bool {
        if (!std.mem.eql(u8, &generation, &self.connection)) return false;
        const projection = self.projection orelse return false;
        const hash = std.mem.readInt(u64, key.digest[0..8], .big);
        for (projection.value().routes.routes) |entry| {
            if (entry.destination == null and std.mem.eql(u8, key.kind, entry.kind) and hash >= entry.first and hash <= entry.last) return true;
        }
        return false;
    }
    /// Returns the displaced lease for release outside the routing lock.
    pub fn install(self: *Cache, result: *results.Result, generation: [16]u8) !?*results.Result {
        const retained = try result.retain();
        const old = self.projection;
        self.projection = retained;
        self.connection = generation;
        return old;
    }
    pub fn moved(self: *Cache, key: Key, result: *results.Result) !?*results.Result {
        const retained = try result.retain();
        const index = found: {
            for (self.hints, 0..) |h, i| if (h) |hint| {
                if (std.mem.eql(u8, &hint.digest, &key.digest)) break :found i;
            };
            const i = self.cursor;
            self.cursor = (i + 1) % self.hints.len;
            break :found i;
        };
        const old = self.hints[index];
        self.hints[index] = .{ .digest = key.digest, .result = retained };
        return if (old) |hint| hint.result else null;
    }
    /// Evict one cached `Moved` hint pointing at a failed/draining endpoint so
    /// subsequent retries route via healthy seeds instead of hammering a dead peer.
    /// Returns the evicted lease for release outside the routing lock.
    pub fn invalidateHint(self: *Cache, target_ep: wire.routing.Endpoint) ?*results.Result {
        for (self.hints) |*slot| if (slot.*) |hint| {
            if (hint.result.value().failure.moved) |m| {
                if (m.endpoint.eql(target_ep)) {
                    slot.* = null;
                    return hint.result;
                }
            }
        };
        return null;
    }
    /// Evict cached topology projection if any route points at `target_ep` so calls
    /// fall back to healthy seeds until a fresh projection is fetched.
    pub fn invalidateProjectionEndpoint(self: *Cache, target_ep: wire.routing.Endpoint) ?*results.Result {
        const proj = self.projection orelse return null;
        for (proj.value().routes.routes) |entry| {
            if (entry.destination) |dst| {
                if (dst.endpoint.eql(target_ep)) {
                    self.projection = null;
                    self.connection = @splat(0);
                    return proj;
                }
            }
        }
        return null;
    }
};
