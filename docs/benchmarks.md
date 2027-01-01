# Burnish Benchmarks

**English** | [한국어](benchmarks.ko.md)

This page summarizes end-to-end HTTP/JSON, relational join, distributed Multi-Raft, vector, and aggregation measurements for **Burnish `v0.3.1`** alongside tuned reference engines. Every workload verifies responses against an independent oracle.

Benchmark harnesses live under [`tools/performance/`](../tools/performance/).

## Environment and methodology

- **Machine**: Apple M1 (8 cores: 4 performance + 4 efficiency), 16 GiB RAM, macOS, local NVMe SSD, sequential idle runs
- **Build**: Burnish `v0.3.1` (`82b5158`, Zig `0.17.1`, `ReleaseFast`)
- **Reference engines**:
  - **Elasticsearch `9.5.6`** (tuned per official recommendations for refresh interval, bulk sizing, shard layout, and heap `-Xms2g -Xmx2g`)
  - **Qdrant `1.21.0`** (loaded using the official bulk procedure: `indexing_threshold=0` during upsert, then enabled and awaited until `status == "green"` and `indexed_vectors_count == n_docs`)
- **Disk and RSS accounting**:
  - On-disk footprints are measured from actual allocated blocks (`st_blocks * 512`, matching `du`) rather than logical apparent file sizes, avoiding inflation from preallocated sparse WAL files.
  - In P5 vector runs, **both** live post-build RSS (immediately after indexing/compaction) and steady-state post-restart RSS (after a symmetric clean stop+start) are reported across all three engines.
- **Protocol parity**: Same HTTP/1.1 keep-alive JSON transport, same compiled Rust load generator (`http_loadgen.rs`), and same document bodies.

---

## 1. Full-text indexing and HTTP search (127,284 Wikipedia articles, 1.75 GB raw)

- **Schema & visibility notes**: Numeric fields (`text_bytes`, `updated_at`) use `fast: true, filter_index: true` (`indexed: false` for decimal-string inverted terms) in Burnish vs Elasticsearch's default `long` (BKD tree + docvalues). `nrt_4s` uses matched `8 MiB` bulk batches on both engines. `all_visible_ms` measures Burnish via 100 ms NRT count polling vs Elasticsearch's synchronous `_refresh` call. Burnish passes `oracle_errors = 0` on all 21 query families; Elasticsearch's Unicode `whitespace` tokenizer matches 2 extra documents on `history` (`36,918` vs `36,916` ASCII-whitespace oracle, `0.005%`).

| Metric (4 shards unless noted, `c1 p50`) | Burnish `v0.3.1` | Elasticsearch 9.5.6 |
| --- | ---: | ---: |
| Batch ingest (`batch_4s`, `all_visible_ms`) | 21,990 ms | 31,196 ms |
| Continuous NRT ingest (`nrt_4s`, matched `8 MiB` batches) | 21,493 ms | 30,143 ms |
| Mixed ingest + 50 QPS concurrent search (`ingest / p50 / p99`) | 21.4 s / 1.77 ms / 162.0 ms | 31.5 s / 4.89 ms / 39.5 ms |
| Post-shutdown disk (`st_blocks`, `batch_4s` / `batch_1s`) | 1,732 MiB / 1,645 MiB | 1,740 MiB / 1,707 MiB |
| Post-ingest RSS (`batch_4s` / `batch_1s`) | 469 MiB / 482 MiB | 2,322 MiB / 2,439 MiB |
| `empty_result` | 178 us | 266 us |
| `term_low_quantum` | 395 us | 1,591 us |
| `term_med_science` (`c1` / `c32 QPS`) | 421 us / 7,837 QPS | 740 us / 5,261 QPS |
| `term_high_history_wand` (`c1` / `c32 QPS`) | 531 us / 6,728 QPS | 646 us / 4,252 QPS |
| `and_united_states` | 871 us | 1,846 us |
| `and_world_war_century` / `and_us_mil_hist` | 942 us / 1,130 us | 830 us / 928 us |
| `or_4term_exact` / `or_4term_wand` | 1,061 us / 1,054 us | 1,611 us / 812 us |
| `sort_tb_desc` (`c1` / `c16 QPS`) | 565 us / 6,331 QPS | 1,275 us / 2,615 QPS |
| `prefix_scien` | 615 us | 1,214 us |
| `phrase0` / `phrase2_united_states` | 2,706 us / 2,742 us | 2,581 us / 2,871 us |
| `fuzzy1_histry` | 1,444 us | 5,725 us |
| `range_and_term` | 584 us | 1,670 us |
| `fetch_top10_source` (4 shards) | 1,225 us | 1,039 us |

---

## 2. Dynamic relations and cross-shard joins

Independent Python graph oracle passed 12/12 query scenarios and 4/4 mutation scenarios (`oracle_errors = 0`). Both **ES Denormalized** (flattened static read) and **ES App Semijoin** (normalized multi-RPC read) are shown so the read-vs-write tradeoff is explicit.

| Scenario (`burnish_4s`, `c1 p50` / `c16 QPS`) | Burnish `v0.3.1` (independent shards) | ES 9.5.6 (Parent-Child / Denormalized) | ES 9.5.6 (App Semijoin) |
| --- | ---: | ---: | ---: |
| Static tree `1-hop` | 893 us / 2,927 QPS | 1,138 us / 3,805 QPS (Parent-Child colocated) | — |
| Static tree `2–10 hop` | 1,060–1,612 us | 479–1,017 us (Parent-Child colocated) | — |
| Static tree `and_not_branch` | 1,131 us / 2,267 QPS | 512 us / 5,630 QPS (Parent-Child colocated) | — |
| Many-to-many `ecom_3hop_selective` | 1,320 us / 1,958 QPS | 1,502 us / 3,058 QPS (denormalized) | 7,309 us / 648 QPS |
| Many-to-many `ecom_3hop_hub` | 1,061 us / 2,796 QPS | 1,013 us / 4,717 QPS (denormalized) | 3,774 us / 865 QPS |
| `rag_acl_3hop` (user → group → doc → chunk) | 984 us / 2,807 QPS | 572 us / 10,506 QPS (denormalized) | 2,233 us / 1,296 QPS |
| `org_branch_and_not` | 1,359 us / 2,132 QPS | — | 3,008 us / 1,009 QPS |
| `cyclic_2hop` / `cyclic_3hop` | 2,251 us / 2,563 us | — | 6,003 us / 18,852 us |
| Hub attribute update (`6,628` affected docs) | 6.53 ms (`1` doc written, `0` re-indexed) | 756.6 ms (`12,337` docs re-indexed) | — |
| ACL revocation (`410` affected chunks) | 10.04 ms (`1` doc written, `0` stale hits) | 99.5 ms (`500` docs re-indexed) | — |
| Target delete + recreate reconnection | `50 → 0 → 50` (`0` child rewrites) | — | — |

When permissions and relations rarely change and can be pre-flattened into documents, denormalized Elasticsearch reads (`rag_acl_3hop` `572 us / 10.5K QPS`) are faster. Burnish targets workloads where hubs and ACL edges change dynamically and cannot absorb fan-out re-indexing or multi-RPC client semijoins.

---

## 3. Distributed Multi-Raft (`RF=3`, loopback 3-node) and recovery

Verified on 20,000 Wikipedia articles with 4 shards per cluster. Cross-engine 3-node Elasticsearch numbers are intentionally omitted on this single 8-core 16 GiB laptop because co-locating three JVMs on one host saturates CPU/memory and conflates JVM cold boot (~8–10 s) with WAL replay; fair multi-node cross-engine comparisons require physically separated machines.

| Metric (Burnish `v0.3.1`, 20,000 docs) | 1-node (`RF=1`) | 3-node loopback (`RF=3`) |
| --- | ---: | ---: |
| Bulk ingest (`durable_ms`) | 1,813 ms | 4,708 ms |
| Post-ingest total RSS / disk (`st_blocks`) | 308 MiB / 236 MiB | 860 MiB / 709 MiB |
| Single `PUT` latency (`p50` / `p99`) | 4.90 ms / 6.95 ms | 11.78 ms / 41.31 ms |
| Read throughput (`c8`, `science`, `nrt` / `fresh`) | 11,762 / 11,133 QPS | 11,242 / 5,051 QPS |
| Clean `SIGTERM` warm restart (incl. process boot, 20,100 docs) | 434 ms | 460 ms |
| `SIGKILL` WAL replay recovery (incl. process boot, 20,200 docs, 0 loss) | 438 ms | 444 ms |
| Leader `SIGKILL` failover (write resume / rejoin, `50/50` outage writes, `20,250` verified) | — | 14.8 ms / 118.3 ms |

---

## 4. Dense vectors (`25K × 768d`, synthetic clustered parity)

All three engines were configured to single-segment parity (`--fair-1seg`) on the same synthetic 64-cluster Gaussian 768-dimensional dataset (`~73 MiB` raw vectors, fully RAM-resident) and verified against exact brute-force top-10 ground truth. Because this dataset is synthetic and fits in RAM, high Recall@10 values do not directly generalize to real-world out-of-RAM embeddings.

| Engine (`--fair-1seg`) | Build time | RSS (live / post-restart) | Disk (`st_blocks`) | `ef=32` R@10 / `p50` / `c8 QPS` | `ef=64` R@10 / `p50` / `c8 QPS` | `sel_50` Filtered R@10 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Burnish `v0.3.1` FP32 | 14.85 s | 296 / 107 MiB | 151 MiB | 0.980 / 435 us / 6,688 | 1.000 / 460 us / 6,797 | 0.968 |
| ES 9.5.6 FP32 | 14.28 s | 1,663 / 2,475 MiB | 75 MiB | 0.975 / 3,586 us / 1,102 | 0.993 / 2,950 us / 1,671 | 0.931 |
| Qdrant 1.21.0 FP32 | 7.41 s | 478 / 352 MiB | 223 MiB | 0.971 / 343 us / 7,832 | 0.998 / 368 us / 7,573 | 0.812 |
| Burnish `v0.3.1` INT8 | 11.01 s | 233 / 126 MiB | 170 MiB | 0.988 / 414 us / 7,138 | 1.000 / 414 us / 6,892 | 0.974 |
| ES 9.5.6 INT8 | 15.14 s | 2,045 / 2,466 MiB | 94 MiB | 0.922 / 4,718 us / 1,170 | 0.936 / 3,309 us / 1,397 | 0.900 |
| Qdrant 1.21.0 INT8 | 6.77 s | 497 / 370 MiB | 241 MiB | 0.970 / 317 us / 9,380 | 0.995 / 288 us / 9,427 | 0.835 |

---

## 5. Aggregations (100,000 documents)

Independent exact oracle verified sums, min/max, bucket counts, and percentiles (`cardinality_hll` uses each engine's default HyperLogLog precision: ES `precision_threshold=3000` vs Burnish HLL register precision).

| Aggregation (`c1 p50` / `c8 QPS`) | Burnish `v0.3.1` | Elasticsearch 9.5.6 |
| --- | ---: | ---: |
| `terms_low_card` | 561 us / 4,191 QPS | 1,741 us / 1,876 QPS |
| `terms_med_card` | 824 us / 2,035 QPS | 5,800 us / 253 QPS |
| `composite_cat_region` | 755 us / 2,437 QPS | 1,547 us / 1,537 QPS |
| `date_histogram_month` | 554 us / 4,097 QPS | 1,505 us / 1,479 QPS |
| `cardinality_hll` | 1,134 us / 1,390 QPS | 1,275 us / 1,225 QPS |
| `stats_price` / `histogram_price` | 705 us / 778 us | 2,138 us / 1,606 us |
| `percentiles_price` | 3,070 us / 449 QPS | 3,203 us / 424 QPS |
| `terms_high_card` (20K buckets, exact default) | 3,254 us / 401 QPS | — |
| `terms_high_card` (20K buckets, `shard_size=40` approx) | 782 us / 2,661 QPS | 1,575 us / 1,439 QPS |

---

## Where Burnish is currently behind

- **Dedicated vector DB build & unfiltered query latency**: Qdrant `1.21.0` builds the 25K single-segment HNSW graph faster (`6.77–7.41 s` vs `11.01–14.85 s`) and achieves lower unfiltered latency and higher QPS (`288–368 us / 7.6–9.4K QPS` vs `414–460 us / 6.8–6.9K QPS`). In the same run, Burnish uses `1.6–2.1×` less live RSS (`2.9–3.3×` less post-restart RSS), `1.4–1.5×` less disk (`151–170 MiB` vs `223–241 MiB`), and higher `sel_50` filtered recall (`0.968–0.974` vs `0.812–0.835`), while Elasticsearch has the smallest vector disk footprint (`75–94 MiB`).
- **Concurrent bulk-ingest search tail (`mixed_4s` p99)**: Under 50 QPS concurrent reads during full-speed bulk ingest, Burnish finishes ingest faster (`21.4 s` vs `31.5 s`) with lower median read latency (`1.77 ms` vs `4.89 ms`), but shows a higher tail `p99` (`162.0 ms` vs `39.5 ms`) during synchronous segment flush/commit windows.
- **Stored source fetch and some text queries**: On 4 shards, Elasticsearch is slightly faster on `fetch_top10_source` (`1,039 us` vs `1,225 us`), `phrase0` (`2,581 us` vs `2,706 us`), `and_world_war_century` (`830 us` vs `942 us`), `and_us_mil_hist` (`928 us` vs `1,130 us`), and `or_4term_wand` (`812 us` vs `1,054 us`).
- **Exact high-cardinality terms by default**: Burnish computes exact counts across all 20K buckets by default (`3,254 us`), which is slower than Elasticsearch's default approximate `shard_size=40` cutoff (`1,673 us`). Opting into `shard_size=40` in Burnish drops latency to `782 us`, with `other_docs_exact=false` reported explicitly.
- **Static colocated trees & static denormalized reads**: When documents can be pinned to one shard (`routing=root_id`) or flattened ahead of time without frequent hub/ACL mutations, Elasticsearch Parent-Child (`0.48–1.02 ms`) and denormalized single-index queries (`rag_acl_3hop` `572 us / 10.5K QPS`) outperform Burnish's cross-shard relation joins (`0.98–1.61 ms`).

## What is not yet measured

These runs were performed on a single 16 GiB macOS machine. The following environments need dedicated hardware before drawing conclusions:

- **1M to 100M documents and disk-bound I/O**: Workloads where index size exceeds RAM and storage I/O dominates.
- **Linux `cgroup v2` resource isolation**: Strict `memory.max` / `cpu.max` caps and cold page-cache drops on Linux kernels (`epoll`/`io_uring`/`fdatasync`).
- **Physically separated 3+ node LAN clusters**: Real network RTT, packet loss, partition injection (`tc netem`), and multi-host cross-engine comparisons.
- **Large-scale real-world embeddings (`1M–10M` vectors)**: Memory and build scaling well beyond 25K synthetic clustered vectors.
- **Long-duration soak runs (6–24 hours)**: Memory stability, compaction debt, and WAL/CSR growth under sustained mixed load.

## Reproducing locally

All P2–P5 scripts and verification oracles are in [`tools/performance/`](../tools/performance/) (`p2_http/`, `p3_relations/`, `p4_distributed/`, `p5_vec_hybrid_agg/`). See [`tools/performance/README.md`](../tools/performance/README.md) for setup and commands.
