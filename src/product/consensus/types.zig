//! Owned Raft values. No filesystem, network or application state.
const std = @import("std");
const A = std.mem.Allocator;
pub const NodeId = u64;
pub const GroupId = u64;
/// Dedicated Raft consensus group for cluster metadata, placement, and schemas.
pub const meta_group: GroupId = 0;
pub const Buffer = opaque {
    const Data = struct {
        allocator: A,
        references: std.atomic.Value(usize) = .init(1),
        bytes: []u8,
        wal_tail_offset: u32 = 0,
        wal_tail_compressed: ?*Buffer = null,
    };
    pub const WalTail = struct { offset: u32, compressed: *const Buffer };
    fn data(self: *const Buffer) *Data {
        return @ptrCast(@alignCast(@constCast(self)));
    }
    /// Producer-only storage before publication. Mutable borrow ends at finish;
    /// failed producers deinit it. No IO or application policy lives here.
    pub const Output = struct {
        owner: ?*Data,
        pub fn bytes(self: *@This()) []u8 {
            return self.owner.?.bytes;
        }
        pub fn finish(self: *@This()) *Buffer {
            const d = self.owner.?;
            self.owner = null;
            return @ptrCast(d);
        }
        pub fn deinit(self: *@This()) void {
            if (self.owner) |d| {
                const a = d.allocator;
                if (d.wal_tail_compressed) |c| c.release();
                a.free(d.bytes);
                a.destroy(d);
                self.owner = null;
            }
        }
    };
    pub fn output(a: A, length: usize) !Buffer.Output {
        const d = try a.create(Data);
        errdefer a.destroy(d);
        d.* = .{ .allocator = a, .bytes = try a.alloc(u8, length) };
        return .{ .owner = d };
    }
    pub fn copy(a: A, input: []const u8) !*Buffer {
        var pending = try output(a, input.len);
        @memcpy(pending.bytes(), input);
        return pending.finish();
    }
    pub fn bytes(self: *const Buffer) []const u8 {
        return self.data().bytes;
    }
    /// Producer-only attachment before publication: binds a pre-compressed raw
    /// DEFLATE stream covering `self.bytes()[tail_offset..]` so the serial WAL
    /// IO thread emits the compressed entry via O(1) memcpy without recompressing.
    pub fn attachWalTail(self: *Buffer, tail_offset: u32, compressed: *Buffer) !void {
        const d = self.data();
        std.debug.assert(d.wal_tail_compressed == null and tail_offset <= d.bytes.len);
        d.wal_tail_offset = tail_offset;
        d.wal_tail_compressed = try compressed.retain();
    }
    pub fn walTail(self: *const Buffer) ?WalTail {
        const d = self.data();
        const c = d.wal_tail_compressed orelse return null;
        return .{ .offset = d.wal_tail_offset, .compressed = c };
    }
    pub fn retain(self: *const Buffer) !*Buffer {
        const d = self.data();
        var old = d.references.load(.monotonic);
        while (true) {
            if (old == 0 or old == std.math.maxInt(usize)) return error.ReferenceOverflow;
            if (d.references.cmpxchgWeak(old, old + 1, .monotonic, .monotonic)) |actual| old = actual else return @constCast(self);
        }
    }
    pub fn release(self: *Buffer) void {
        const d = self.data();
        const old = d.references.fetchSub(1, .acq_rel);
        std.debug.assert(old != 0);
        if (old != 1) return;
        const a = d.allocator;
        if (d.wal_tail_compressed) |c| c.release();
        a.free(d.bytes);
        a.destroy(d);
    }
};
pub const Kind = enum(u16) { noop = 1, command = 2, configuration = 3 };
pub const Entry = struct {
    index: u64,
    term: u64,
    kind: Kind,
    payload: ?*Buffer,
    pub fn clone(self: Entry) !Entry {
        var copy_ = self;
        if (self.payload) |p| copy_.payload = try p.retain();
        return copy_;
    }
    pub fn deinit(self: *Entry) void {
        if (self.payload) |p| p.release();
        self.* = undefined;
    }
    pub fn size(self: Entry) usize {
        return 22 + if (self.payload) |p| p.bytes().len else @as(usize, 0);
    }
};
pub const HardState = struct { term: u64 = 0, vote: NodeId = 0, commit: u64 = 0 };
pub const Configuration = struct {
    incoming: []const NodeId,
    outgoing: []const NodeId = &.{},
    learners: []const NodeId = &.{},
    pub fn validate(self: Configuration) !void {
        if (self.incoming.len == 0) return error.InvalidConfiguration;
        for ([_][]const NodeId{ self.incoming, self.outgoing, self.learners }) |list| for (list, 0..) |id, i| if (id == 0 or (i != 0 and list[i - 1] >= id)) return error.InvalidConfiguration;
        for (self.learners) |id| if (has(self.incoming, id) or has(self.outgoing, id)) return error.InvalidConfiguration;
    }
    pub fn voter(self: Configuration, id: NodeId) bool {
        return has(self.incoming, id) or has(self.outgoing, id);
    }
    pub fn member(self: Configuration, id: NodeId) bool {
        return self.voter(id) or has(self.learners, id);
    }
    pub fn clone(self: Configuration, a: A) !Configuration {
        const incoming = try a.dupe(NodeId, self.incoming);
        errdefer a.free(incoming);
        const outgoing = try a.dupe(NodeId, self.outgoing);
        errdefer a.free(outgoing);
        return .{ .incoming = incoming, .outgoing = outgoing, .learners = try a.dupe(NodeId, self.learners) };
    }
    pub fn deinit(self: *Configuration, a: A) void {
        a.free(self.incoming);
        a.free(self.outgoing);
        a.free(self.learners);
        self.* = undefined;
    }
};
pub fn has(ids: []const NodeId, id: NodeId) bool {
    for (ids) |candidate| if (candidate == id) return true;
    return false;
}
pub const Snapshot = struct { index: u64, term: u64, configuration: Configuration, manifest: [32]u8 };
pub const Message = struct {
    group: GroupId = 1,
    from: NodeId,
    to: NodeId,
    term: u64,
    body: union(enum) {
        pre_vote: Vote,
        pre_vote_reply: VoteReply,
        vote: Vote,
        vote_reply: VoteReply,
        append: struct { previous: u64, previous_term: u64, commit: u64, entries: []const Entry },
        append_reply: struct { index: u64, reject: bool = false, hint: u64 = 0 },
        heartbeat: struct { commit: u64, context: u64 = 0 },
        heartbeat_reply: u64,
        snapshot: Snapshot,
    },
    pub const Vote = struct { last_index: u64, last_term: u64 };
    pub const VoteReply = struct { granted: bool };
};
pub const Persist = struct { group: GroupId = 1, id: u64, hard: HardState, truncate_from: ?u64 = null, entries: []const Entry = &.{}, snapshot: ?Snapshot = null };
pub const Fetch = struct { id: u64, first: u64, last: u64, peer: NodeId };
pub const Output = union(enum) {
    persist: Persist,
    send: struct { message: Message, after: u64 },
    fetch: Fetch,
    apply: struct { first: u64, last: u64 },
    read_ready: struct { id: u64, index: u64 },
    read_failed: u64,
    role: struct { role: Role, leader: NodeId },
    deadline: struct { kind: enum { election, heartbeat }, due: u64 },
    install: Snapshot,
};
pub const Role = enum { follower, pre_candidate, candidate, leader };
/// A completed turn owns all payload references and descriptor arrays until
/// deinit. Consumers must retain/copy before handing outputs to async workers.
pub const Turn = struct {
    allocator: A,
    arena: std.heap.ArenaAllocator,
    outputs: std.ArrayList(Output) = .empty,
    buffers: std.ArrayList(*Buffer) = .empty,
    pub fn init(a: A) Turn {
        return .{ .allocator = a, .arena = .init(a) };
    }
    pub fn deinit(self: *Turn) void {
        for (self.buffers.items) |p| p.release();
        self.buffers.deinit(self.allocator);
        self.outputs.deinit(self.allocator);
        self.arena.deinit();
        self.* = undefined;
    }
    pub fn emit(self: *Turn, output: Output) !void {
        try self.outputs.append(self.allocator, output);
    }
    pub fn entries(self: *Turn, input: []const Entry) ![]const Entry {
        const result = try self.arena.allocator().dupe(Entry, input);
        for (result) |*entry| if (entry.payload) |p| {
            try self.buffers.ensureUnusedCapacity(self.allocator, 1);
            entry.payload = try p.retain();
            self.buffers.appendAssumeCapacity(entry.payload.?);
        };
        return result;
    }
    pub fn snapshot(self: *Turn, input: Snapshot) !Snapshot {
        var copy_ = input;
        copy_.configuration = try input.configuration.clone(self.arena.allocator());
        return copy_;
    }
    pub fn send(self: *Turn, message: Message, after: u64) !void {
        var copy_ = message;
        switch (message.body) {
            .append => |append| copy_.body.append.entries = try self.entries(append.entries),
            .snapshot => |s| copy_.body.snapshot = try self.snapshot(s),
            else => {},
        }
        try self.emit(.{ .send = .{ .message = copy_, .after = after } });
    }
};
