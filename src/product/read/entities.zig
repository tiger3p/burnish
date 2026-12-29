//! Entity key and metadata anchor image (`BRBREF01`).
//!
//! Stores canonical entity metadata (`present`, `incarnation`, `revision`, `version`)
//! and compact 16-byte `BodyStore` locators (`BodyRef`) packed inside `Anchor.generation`
//! — zero duplicated field columns or legacy WAL locators.
const std = @import("std");
const A = std.mem.Allocator;
const codec = @import("../codec.zig");
const ids = @import("../source/identity.zig");
const RunMap = @import("run_map.zig").RunMap;
pub const BodyRef = @import("../shard/body_store.zig").BodyRef;

pub const Anchor = struct {
    pub const encoded_bytes = 1 + 32 + 32 + 32 + 8 + 8;
    pub const body_ref_magic = "BRBREF01";
    metadata: ids.Metadata,
    generation: [32]u8,
    version: u64,
    expires_at_ms: u64 = 0,

    pub inline fn isExpiredAt(self: Anchor, eval_ms: u64) bool {
        return self.expires_at_ms != 0 and self.expires_at_ms <= eval_ms;
    }

    /// Pack a snapshot-exact 16-byte `BodyStore` locator (`BodyRef`) inside the
    /// fixed 32-byte `Anchor.generation` field (zero extra bytes in `BRIMAGE6`).
    pub fn packBodyRef(revision: [32]u8, ref: BodyRef) [32]u8 {
        if (ref.isEmpty()) return revision;
        var out: [32]u8 = undefined;
        @memcpy(out[0..8], body_ref_magic);
        std.mem.writeInt(u32, out[8..12], ref.part_id, .little);
        std.mem.writeInt(u32, out[12..16], ref.block_offset, .little);
        std.mem.writeInt(u32, out[16..20], ref.in_block_offset, .little);
        std.mem.writeInt(u32, out[20..24], ref.raw_len, .little);
        @memcpy(out[24..32], revision[0..8]);
        return out;
    }

    pub fn bodyRef(self: Anchor) BodyRef {
        if (!self.metadata.present) return BodyRef.empty;
        if (!std.mem.eql(u8, self.generation[0..8], body_ref_magic)) return BodyRef.empty;
        return .{
            .part_id = std.mem.readInt(u32, self.generation[8..12], .little),
            .block_offset = std.mem.readInt(u32, self.generation[12..16], .little),
            .in_block_offset = std.mem.readInt(u32, self.generation[16..20], .little),
            .raw_len = std.mem.readInt(u32, self.generation[20..24], .little),
        };
    }

    pub fn encode(self: Anchor) [encoded_bytes]u8 {
        var out: [encoded_bytes]u8 = undefined;
        out[0] = @intFromBool(self.metadata.present);
        @memcpy(out[1..33], &self.metadata.incarnation);
        @memcpy(out[33..65], &self.metadata.revision);
        @memcpy(out[65..97], &self.generation);
        std.mem.writeInt(u64, out[97..105], self.version, .little);
        std.mem.writeInt(u64, out[105..113], self.expires_at_ms, .little);
        return out;
    }

    pub fn write(self: Anchor, w: *codec.Writer) !void {
        const bytes = self.encode();
        try w.bytes.appendSlice(w.allocator, &bytes);
    }

    pub fn read(r: *codec.Reader) !Anchor {
        const out = Anchor{
            .metadata = .{
                .present = (try r.int(u8)) == 1,
                .incarnation = (try r.take(32))[0..32].*,
                .revision = (try r.take(32))[0..32].*,
            },
            .generation = (try r.take(32))[0..32].*,
            .version = try r.int(u64),
            .expires_at_ms = try r.int(u64),
        };
        try r.end();
        return out;
    }
};

pub const Entities = struct {
    keys: RunMap = .{},

    pub fn fork(self: Entities) !Entities {
        return .{ .keys = try self.keys.fork() };
    }

    pub fn deinit(self: *Entities) void {
        self.keys.deinit();
    }

    pub fn anchor(self: *const Entities, a: A, key: ids.EntityKey) !?Anchor {
        var w = codec.Writer{ .allocator = a };
        defer w.deinit();
        try ids.writeEntity(&w, key);
        const val = try self.keys.get(w.bytes.items) orelse return null;
        defer val.deinit();
        var r = codec.Reader{ .bytes = val.bytes };
        return try Anchor.read(&r);
    }

    pub const Scan = struct {
        keys: RunMap.Search,
        address: codec.Writer,

        pub fn deinit(self: *Scan) void {
            self.keys.deinit();
            self.address.deinit();
        }

        pub fn anchor(self: *Scan, key: ids.EntityKey) !?Anchor {
            self.address.bytes.clearRetainingCapacity();
            try ids.writeEntity(&self.address, key);
            var r = codec.Reader{ .bytes = try self.keys.get(self.address.bytes.items) orelse return null };
            return try Anchor.read(&r);
        }
    };

    pub const Entity = struct {
        image: *const Entities,
        key: ids.EntityKey,
        anchor: Anchor,
    };

    pub fn entity(self: *const Entities, a: A, key: ids.EntityKey) !?Entity {
        return .{ .image = self, .key = key, .anchor = try self.anchor(a, key) orelse return null };
    }
};
