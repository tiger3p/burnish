# Burnish Cluster Lock Ordering Specification (Single Source of Truth)

All mutexes across `src/product/cluster/` and `src/product/shard/` MUST be acquired strictly in ascending rank order below. Never acquire a lower-rank lock while holding a higher-rank lock.

## 1. Global Lock Hierarchy (Rank 1 → Rank 7)

| Rank | Lock | Owner | Scope & Constraints |
|---:|---|---|---|
| **1** | `ClusterNode.reload_lock` | `ClusterNode` | Serializes hot TLS/credential reloads (`SIGHUP`, `/admin/reload`). Never held inside `raftLoop` or shard workers. |
| **1** | `ClusterNode.mgmt_lock` | `ClusterNode` | Serializes online control-plane RPCs (`schema`, `layout`, `membership`, `owner`, `backup`, `restore`, `by_query`). |
| **1** | `ClusterNode.keyring_sync_lock` | `ClusterNode` | Serializes at-rest keyring sync and WAL key rotation. |
| **2** | `ShardWorker.ckpt_lock` | `ShardWorker` | Serializes `restart.save` / `restart.openHlc` and hot snapshot reinstall per shard. |
| **2** | `ClusterNode.raft_lock` | `ClusterNode` | Protects `raft_host`, `meta`, `inflight_waiters`, and `rev.{reverse_queue,inflight_local_revs}`. Never held across disk `fsync` or Core indexing. |
| **3** | `ShardWorker.apply.lock` | `ShardWorker.ApplyQueueState` | Per-shard strict FIFO commit apply queue. **Strict order: `apply.lock` → `ShardWorker.lock` (NEVER reverse).** |
| **4** | `ShardWorker.lock` | `ShardWorker` | Protects shard `engine` mutations, `closed_ts` waits, `bulk` coalescing buffer, `backup` lease, and checkpoint receipts. |
| **5** | `ClusterNode.leader_lock` | `ClusterNode` | Protects `shard_leaders` (atomic `(node, term)` hints), `route_cache`, `route_meta_snap`. Short critical sections only. |
| **5** | `ClusterNode.schema_lock` | `ClusterNode` | Protects `schemas` map (retained `*Schema` pointers). |
| **5** | `ClusterNode.ingest_lock` | `ClusterNode` | Protects `ingest_sessions` metadata. |
| **6** | `ClusterNode.queue_lock` | `ClusterNode` | Pure-leaf proposal/inbound-raft coalescing queue (never blocks behind `F_FULLFSYNC`). |
| **6** | `ReverseCoordinator.done_lock` | `ReverseCoordinator` | Protects remote reverse delivery tracking (`inflight_remote_rev`, `unacked_origins`, `retry_remote_revs`, `resync_pending`). Acquire **only after** `raft_lock` or standalone. |
| **6** | `ClusterNode.shutdown_lock` | `ClusterNode` | Protects `direct_calls`, TTL reaper stop, and drain/shutdown signaling. |
| **7 (Leaf)** | `ShardWorker.snapshot_lock` | `ShardWorker` | Pure-leaf nanosecond lock protecting `engine.snapshots`, `engine.closed_ts`, `schema_fp_snapshot`, and `kind_name`/`range_*` identity rebinds. **Never held across I/O or allocation.** |
| **7 (Leaf)** | `ShardWorker.body_gate` | `BodyStore.BodyGate` | Pure-leaf lock for concurrent lock-free `BodyStore` reads (`install_epoch` fencing). **NEVER acquires `ShardWorker.lock`.** Enforced by `architecture_guard_test.zig`. |
| **7 (Leaf)** | `ShardWorker.follower_rev.lock` | `ShardWorker.FollowerRevBuffer` | Pure-leaf lock protecting follower reverse delta log & overflow watermarks. |
| **7 (Leaf)** | `PageStore.lock` / `PeerRpc` / `AuditLog` / `ObsLog` / `DiskGuard` | Independent leaf components | Pure-leaf component locks; never call back into `ClusterNode` or `ShardWorker` while held. |

## 2. Executor Pool Acyclic DAG

To eliminate cooperative worker-pool starvation and deadlock:
- **Client / Coordinator pools**: `cpu_exec` (search), `write_exec` (quorum writes), `state_exec` (non-blocking control/reclaim)
- **Leaf Inbound RPC pool**: `rpc_exec` (never submits blocking work to `cpu_exec` or `write_exec`)
- **Outbound Reverse / Snapshot pool**: `rev_exec`
- **Pure-Leaf Compute pool**: `work_exec` (`.data` = ordered `ShardApplyJob`/checkpoints; `.progress` = Core parallel indexing lanes drained via `helpOneProgress()`)
- **Teardown order**: Destroy caller pools (`rev_exec`, `rpc_exec`, `write_exec`, `cpu_exec`) strictly BEFORE `work_exec`, `state_exec`, and `reactor`.
