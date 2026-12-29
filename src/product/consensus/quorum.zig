//! Adapted from raft-rs quorum/{majority,joint}. Copyright TiKV Project Authors, Apache-2.0.
const std = @import("std");
const t = @import("types.zig");
pub const Progress = struct {
    id: t.NodeId,
    matched: u64 = 0,
    next: u64 = 1,
    vote: ?bool = null,
    active: bool = false,
    online: bool = true,
    inflight: usize = 0,
    /// Set by periodic heartbeat ticks (`deadline`) when an in-flight `AppendEntries`
    /// or `Snapshot` has remained unacknowledged for a full heartbeat interval; cleared
    /// on send and on retry so immediate commit/read heartbeats never duplicate sends.
    inflight_stale: bool = false,
    fetch: ?t.Fetch = null,
    /// A slow peer finishes one fixed committed cut before being offered the
    /// next. Core owns selection; the host owns its durable file protection.
    snapshot: ?t.Snapshot = null,
    pub fn clearSnapshot(self: *Progress, a: std.mem.Allocator) void {
        if (self.snapshot) |*snapshot| snapshot.configuration.deinit(a);
        self.snapshot = null;
    }
};
pub fn votes(configuration: t.Configuration, progress: []const Progress) enum { pending, won, lost } {
    const incoming = majorityVotes(configuration.incoming, progress);
    const outgoing = majorityVotes(configuration.outgoing, progress);
    if (incoming == .lost or outgoing == .lost) return .lost;
    return if (incoming == .won and outgoing == .won) .won else .pending;
}
fn majorityVotes(ids: []const t.NodeId, progress: []const Progress) enum { pending, won, lost } {
    if (ids.len == 0) return .won;
    var yes: usize = 0;
    var no: usize = 0;
    for (ids) |id| for (progress) |p| if (p.id == id) {
        if (p.vote) |v| {
            if (v) yes += 1 else no += 1;
        }
        break;
    };
    const need = ids.len / 2 + 1;
    return if (yes >= need) .won else if (no >= need) .lost else .pending;
}
pub fn committed(a: std.mem.Allocator, configuration: t.Configuration, progress: []const Progress) !u64 {
    return @min(try majorityCommit(a, configuration.incoming, progress), try majorityCommit(a, configuration.outgoing, progress));
}
fn majorityCommit(a: std.mem.Allocator, ids: []const t.NodeId, progress: []const Progress) !u64 {
    if (ids.len == 0) return std.math.maxInt(u64);
    const matches = try a.alloc(u64, ids.len);
    defer a.free(matches);
    @memset(matches, 0);
    for (ids, matches) |id, *match| for (progress) |p| if (p.id == id) {
        match.* = p.matched;
        break;
    };
    std.mem.sort(u64, matches, {}, std.sort.desc(u64));
    return matches[ids.len / 2];
}
pub fn acknowledged(configuration: t.Configuration, ids: []const t.NodeId) bool {
    for ([_][]const t.NodeId{ configuration.incoming, configuration.outgoing }) |voters| {
        var count: usize = 0;
        for (voters) |voter| if (t.has(ids, voter)) {
            count += 1;
        };
        if (voters.len != 0 and count < voters.len / 2 + 1) return false;
    }
    return true;
}
