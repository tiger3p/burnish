//! The same owned wire codec is used by local-cost and socket transports.
const std = @import("std");
const t = @import("../consensus/types.zig");
const codec = @import("../codec.zig");
const wire = @import("wire.zig");
const A = std.mem.Allocator;
pub const header_bytes = wire.header_bytes;
pub const Decoded = struct {
    turn: t.Turn,
    message: t.Message,
    sequence: u64,
    epoch: [16]u8,
    pub fn deinit(self: *Decoded) void {
        self.turn.deinit();
        self.* = undefined;
    }
};
pub fn encode(a: A, message: t.Message, sequence: u64, epoch: [16]u8) ![]u8 {
    var body = codec.Writer{ .allocator = a };
    defer body.deinit();
    const tag: u16 = switch (message.body) {
        .pre_vote => 1,
        .pre_vote_reply => 2,
        .vote => 3,
        .vote_reply => 4,
        .append => 5,
        .append_reply => 6,
        .heartbeat => 7,
        .heartbeat_reply => 8,
        .snapshot => 9,
    };
    try body.int(u16, tag);
    try body.int(u64, message.group);
    try body.int(u64, message.from);
    try body.int(u64, message.to);
    try body.int(u64, message.term);
    // Preserve family-2 wire framing (10 reserved zero bytes).
    try body.int(u64, 0);
    try body.int(u8, 0);
    try body.int(u8, 0);
    switch (message.body) {
        .pre_vote, .vote => |vote| {
            try body.int(u64, vote.last_index);
            try body.int(u64, vote.last_term);
        },
        .pre_vote_reply, .vote_reply => |reply| try body.int(u8, @intFromBool(reply.granted)),
        .append => |append| {
            try body.int(u64, append.previous);
            try body.int(u64, append.previous_term);
            try body.int(u64, append.commit);
            try body.int(u32, std.math.cast(u32, append.entries.len) orelse return error.RecordTooLarge);
            for (append.entries) |entry| {
                try body.int(u64, entry.index);
                try body.int(u64, entry.term);
                try body.int(u16, @backingInt(entry.kind));
                if (entry.payload == null and entry.kind != .noop) return error.MissingPayload;
                try body.blob(if (entry.payload) |p| p.bytes() else "");
            }
        },
        .append_reply => |reply| {
            try body.int(u64, reply.index);
            try body.int(u8, @intFromBool(reply.reject));
            try body.int(u64, reply.hint);
        },
        .heartbeat => |heartbeat| {
            try body.int(u64, heartbeat.commit);
            try body.int(u64, heartbeat.context);
        },
        .heartbeat_reply => |context| try body.int(u64, context),
        .snapshot => |snapshot| {
            try body.int(u64, snapshot.index);
            try body.int(u64, snapshot.term);
            try body.config(snapshot.configuration);
            try body.bytes.appendSlice(a, &snapshot.manifest);
        },
    }
    return wire.encode(a, 2, body.bytes.items, sequence, epoch);
}
pub fn decode(a: A, bytes: []const u8, credit: usize) !Decoded {
    if (bytes.len < header_bytes) return error.InvalidFrame;
    const proof = try wire.header(bytes[0..header_bytes], credit);
    return decodeVerified(a, try wire.verify(bytes, proof));
}
pub fn decodeVerified(a: A, packet: wire.Packet) !Decoded {
    if (packet.family != 2) return error.InvalidFrame;
    var turn = t.Turn.init(a);
    errdefer turn.deinit();
    const arena = turn.arena.allocator();
    var r = codec.Reader{ .bytes = packet.body };
    const tag = try r.int(u16);
    var message = t.Message{ .group = try r.int(u64), .from = try r.int(u64), .to = try r.int(u64), .term = try r.int(u64), .body = undefined };
    // Family-2 reserved header slots (unused).
    _ = try r.int(u64);
    _ = try boolean(&r);
    _ = try boolean(&r);
    switch (tag) {
        1, 3 => {
            const vote = t.Message.Vote{ .last_index = try r.int(u64), .last_term = try r.int(u64) };
            message.body = if (tag == 1) .{ .pre_vote = vote } else .{ .vote = vote };
        },
        2, 4 => {
            const granted = try boolean(&r);
            message.body = if (tag == 2) .{ .pre_vote_reply = .{ .granted = granted } } else .{ .vote_reply = .{ .granted = granted } };
        },
        5 => {
            const previous = try r.int(u64);
            const previous_term = try r.int(u64);
            const commit = try r.int(u64);
            const entries = try arena.alloc(t.Entry, try r.count(22));
            for (entries, 0..) |*entry, i| {
                const index = try r.int(u64);
                const term = try r.int(u64);
                const kind = std.enums.fromInt(t.Kind, try r.int(u16)) orelse return error.InvalidFrame;
                const expected = std.math.add(u64, previous, i + 1) catch return error.InvalidFrame;
                if (index != expected or index == std.math.maxInt(u64) or term == 0 or term > message.term) return error.InvalidFrame;
                const bytes_ = try r.blob();
                try turn.buffers.ensureUnusedCapacity(a, 1);
                const payload = try t.Buffer.copy(a, bytes_);
                turn.buffers.appendAssumeCapacity(payload);
                entry.* = .{ .index = index, .term = term, .kind = kind, .payload = payload };
            }
            message.body = .{ .append = .{ .previous = previous, .previous_term = previous_term, .commit = commit, .entries = entries } };
        },
        6 => message.body = .{ .append_reply = .{ .index = try r.int(u64), .reject = try boolean(&r), .hint = try r.int(u64) } },
        7 => message.body = .{ .heartbeat = .{ .commit = try r.int(u64), .context = try r.int(u64) } },
        8 => message.body = .{ .heartbeat_reply = try r.int(u64) },
        9 => {
            const index = try r.int(u64);
            const term = try r.int(u64);
            const configuration = try r.config(arena);
            var hash: [32]u8 = undefined;
            @memcpy(&hash, try r.take(32));
            message.body = .{ .snapshot = .{ .index = index, .term = term, .configuration = configuration, .manifest = hash } };
        },
        else => return error.InvalidFrame,
    }
    try r.end();
    return .{ .turn = turn, .message = message, .sequence = packet.sequence, .epoch = packet.epoch };
}
fn boolean(r: *codec.Reader) !bool {
    const n = try r.int(u8);
    if (n > 1) return error.InvalidFrame;
    return n == 1;
}
