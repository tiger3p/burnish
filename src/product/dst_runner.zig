//! Dedicated High-Volume Deterministic Raft / SharedWal / HLC DST Runner (`ZS-324`).
//!
//! Invoked via `zig build test-raft-dst`:
//!   zig build test-raft-dst -Doptimize=ReleaseFast -Dseeds=10000 -Dhost-seeds=1000
//!   zig build test-raft-dst -Dseed=12345   (100% deterministic single-seed reproduction)
const std = @import("std");
const dst_options = @import("dst_options");
const stage1 = @import("consensus/dst_test.zig");
const stage2 = @import("host/host_dst_test.zig");
const sim_io = @import("journal/sim_io.zig");

test {
    _ = sim_io;
}

test "ZS-324 bulk Stage 1 pure Raft Core DST" {
    const a = std.testing.allocator;
    if (dst_options.single_seed != 0) {
        const st = stage1.runSeed(a, dst_options.single_seed) catch |err| {
            std.debug.print("\n[ZS-324 Stage 1] REPRO FAILED seed={d} err={s}\n", .{ dst_options.single_seed, @errorName(err) });
            return err;
        };
        std.debug.print("[ZS-324 Stage 1] seed={d} PASS (commits={d} reads={d} crashes={d} reconfigs={d} transfers={d})\n", .{
            st.seed,
            st.commits_reached,
            st.reads_completed,
            st.crashes,
            st.reconfigs_started,
            st.transfers_triggered,
        });
        return;
    }

    const total: u64 = dst_options.seeds;
    var commits: u64 = 0;
    var reads: u64 = 0;
    var crashes: u64 = 0;
    var reconfigs: u64 = 0;
    var transfers: u64 = 0;
    var snapshots: u64 = 0;
    var fetches: u64 = 0;

    var s: u64 = 1;
    while (s <= total) : (s += 1) {
        const st = stage1.runSeed(a, s) catch |err| {
            std.debug.print("\n[ZS-324 Stage 1] FAILED at seed={d}/{d}: {s}\n", .{ s, total, @errorName(err) });
            std.debug.print("Reproduce with: zig build test-raft-dst -Dseed={d}\n", .{s});
            return err;
        };
        commits += st.commits_reached;
        reads += st.reads_completed;
        crashes += st.crashes;
        reconfigs += st.reconfigs_started;
        transfers += st.transfers_triggered;
        snapshots += st.snapshots_installed;
        fetches += st.fetches_served;
    }
    std.debug.print("[ZS-324 Stage 1] {d} seeds PASSED (commits={d} reads={d} crashes={d} reconfigs={d} transfers={d} snapshots={d} fetches={d})\n", .{
        total,
        commits,
        reads,
        crashes,
        reconfigs,
        transfers,
        snapshots,
        fetches,
    });
}

test "ZS-324 bulk Stage 2 RaftHost + SharedWal + HLC SimIo DST" {
    const a = std.testing.allocator;
    if (dst_options.single_seed != 0) {
        const st = stage2.runSeed(a, dst_options.single_seed) catch |err| {
            std.debug.print("\n[ZS-324 Stage 2] REPRO FAILED seed={d} err={s}\n", .{ dst_options.single_seed, @errorName(err) });
            return err;
        };
        std.debug.print("[ZS-324 Stage 2] seed={d} PASS (committed={d} power_losses={d} wal_faults={d} compactions={d} reclaimed={d})\n", .{
            st.seed,
            st.committed_entries,
            st.power_losses,
            st.wal_faults,
            st.compactions,
            st.reclaimed_segments,
        });
        return;
    }

    const total: u64 = dst_options.host_seeds;
    var committed: u64 = 0;
    var power_losses: u64 = 0;
    var wal_faults: u64 = 0;
    var compactions: u64 = 0;
    var reclaimed: u64 = 0;

    var s: u64 = 1;
    while (s <= total) : (s += 1) {
        const st = stage2.runSeed(a, s) catch |err| {
            std.debug.print("\n[ZS-324 Stage 2] FAILED at seed={d}/{d}: {s}\n", .{ s, total, @errorName(err) });
            std.debug.print("Reproduce with: zig build test-raft-dst -Dseed={d}\n", .{s});
            return err;
        };
        committed += st.committed_entries;
        power_losses += st.power_losses;
        wal_faults += st.wal_faults;
        compactions += st.compactions;
        reclaimed += st.reclaimed_segments;
    }
    std.debug.print("[ZS-324 Stage 2] {d} seeds PASSED (committed={d} power_losses={d} wal_faults={d} compactions={d} reclaimed={d})\n", .{
        total,
        committed,
        power_losses,
        wal_faults,
        compactions,
        reclaimed,
    });
}
