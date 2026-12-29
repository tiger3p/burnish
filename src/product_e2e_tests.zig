//! Live-cluster, subprocess (`burnish`/`burnish-http`), dynamic C-plugin, and Raft DST E2E test suites.
//! Run via `zig build test-product-e2e` (or full `zig build test-product`).
pub const product = @import("product/root.zig");
pub const burnish_client_sdk = @import("client.zig");

test {
    // 1. Multi-Raft / Host Deterministic Simulation Tests
    _ = @import("product/consensus/dst_test.zig");
    _ = @import("product/host/host_dst_test.zig");

    // 2. Dynamic C ABI plugin tests (require `zig-out/test-plugins/*`)
    _ = @import("product/query/plug1_test.zig");
    _ = @import("product/analysis/lang1_test.zig");

    // 3. Multi-shard HLC query / window / rerank / agg-tree integration suites
    _ = @import("product/cluster/hlc_query_window_test.zig");
    _ = @import("product/cluster/hlc_query_rerank_test.zig");
    _ = @import("product/cluster/hlc_query_test.zig");
    _ = @import("product/cluster/hlc_query_v2_test.zig");
    _ = @import("product/cluster/hlc_agg_tree_test.zig");
    _ = @import("product/cluster/hlc_phase4_test.zig");
    _ = @import("product/cluster/hlc_phase5_test.zig");

    // 4. Live ClusterNode E2E suites (split by domain from legacy cluster_node_test.zig)
    _ = @import("product/cluster/cluster_node_core_test.zig");
    _ = @import("product/cluster/cluster_node_topology_test.zig");
    _ = @import("product/cluster/cluster_node_reverse_test.zig");
    _ = @import("product/cluster/cluster_node_gateway_e2e_test.zig");
    _ = @import("product/cluster/cluster_node_ha_sec_test.zig");

    // 5. GA operational / disk / HTTP / CLI / observability / backup / lifecycle E2E suites
    _ = @import("product/cluster/ga_disk1_test.zig");
    _ = @import("product/cluster/ga_query1_test.zig");
    _ = @import("product/cluster/ga_http1_test.zig");
    _ = @import("product/cluster/ga_cli1_test.zig");
    _ = @import("product/cluster/ga_obs1_test.zig");
    _ = @import("product/cluster/ga_backup1_test.zig");
    _ = @import("product/cluster/ga_life1_test.zig");
}
