//! Honest diagnostic output directly from unified Multi-Raft `ClusterNode`.
const std = @import("std");
const ClusterNode = @import("../product/cluster/cluster_node.zig").ClusterNode;

pub fn write(node: *ClusterNode, out: *std.Io.Writer) !void {
    const m = node.metrics();
    try out.writeAll("diagnostics ");
    try std.json.Stringify.value(.{
        .process = @import("../runtime/observation/process.zig").read(),
        .clock_pair = @import("../runtime/observation/clock.zig").capture(node.io),
        .multi_raft = .{
            .node_id = m.node_id,
            .mounted_shard_groups = m.mounted_shard_groups,
            .total_cluster_shards = m.total_cluster_shards,
            .shard_proposals = m.shard_proposals,
            .meta_proposals = m.meta_proposals,
            .group_commits = m.group_commits,
            .shared_wal_fsyncs = m.shared_wal_fsyncs,
            .shared_wal_bytes = m.shared_wal_bytes,
            .wal_segments = m.wal_segments,
            .wal_unlinked_segments = m.wal_unlinked_segments,
            .checkpoints_written = m.checkpoints_written,
            .forward_writes = m.forward_writes,
            .remote_queries = m.remote_queries,
            .total_live_docs = m.total_live_docs,
        },
        .heap_charges = .{
            .data = m.data_heap_used,
            .control = m.control_heap_used,
            .native = m.native_heap_used,
        },
        .snapshot = .{
            .snapshot_complete = m.snapshot_complete,
        },
    }, .{}, out);
    try out.writeByte('\n');
}
