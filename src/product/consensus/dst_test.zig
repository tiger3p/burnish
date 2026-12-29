//! Stage 1 Pure Raft Core DST Tests (`ZS-324`).
//! - Fast 16-seed smoke suite runs automatically in `zig build test-product`.
//! - Bulk / single-seed deterministic reproduction runs via `zig build test-raft-dst`
//!   (`-Dseeds=10000` or `-Dseed=12345`).
const std = @import("std");
const dst = @import("dst_sim.zig");

pub fn runSeed(a: std.mem.Allocator, seed: u64) !dst.SimStats {
    const node_count: usize = if ((seed & 1) == 0) 3 else 5;
    var sim = try dst.Simulator.init(a, .{
        .seed = seed,
        .node_count = node_count,
        .chaos_ticks = 260,
        .heal_ticks = 400,
    });
    defer sim.deinit();
    return sim.run();
}

test "ZS-324 Stage 1 Raft Core DST smoke (16 deterministic seeds: 3-node & 5-node Joint Consensus, partitions, crashes, ReadIndex, snapshots)" {
    const a = std.testing.allocator;
    var total_commits: u64 = 0;
    var total_reads: u64 = 0;
    var total_crashes: u64 = 0;
    var total_reconfigs: u64 = 0;
    var total_transfers: u64 = 0;
    var total_snapshots: u64 = 0;

    for (1..17) |s| {
        const st = runSeed(a, @intCast(s)) catch |err| {
            std.debug.print("ZS-324 Stage 1 DST FAILED on seed={d}: {s}\n", .{ s, @errorName(err) });
            return err;
        };
        total_commits += st.commits_reached;
        total_reads += st.reads_completed;
        total_crashes += st.crashes;
        total_reconfigs += st.reconfigs_started;
        total_transfers += st.transfers_triggered;
        total_snapshots += st.snapshots_installed;
    }

    try std.testing.expect(total_commits > 0);
    try std.testing.expect(total_reads > 0);
    try std.testing.expect(total_crashes > 0);
    try std.testing.expect(total_reconfigs > 0);
    try std.testing.expect(total_transfers > 0);
    try std.testing.expect(total_snapshots > 0);
}
