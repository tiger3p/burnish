# Burnish Benchmarks

**English** | [한국어](benchmarks.ko.md)

This page summarizes end-to-end HTTP/JSON, relational join, distributed Multi-Raft, vector, and aggregation measurements for Burnish alongside tuned reference engines. Every workload verifies responses against an independent oracle (`oracle_errors = 0`).

Benchmark harnesses live under [`tools/performance/`](../tools/performance/).

## Environment and baselines

- **Machine**: Apple M1 (8 cores: 4 performance + 4 efficiency), 16 GiB RAM, macOS, local NVMe SSD, sequential idle runs
- **Build**: `ReleaseFast`
- **Measured commit**: `ed80cb9d` (taken prior to the Zig `0.17.1` upgrade, column-only COW `ValueImage` `PATCH`, 4:1 geometric dense-vector compaction, and `v0.1.0` repository split; `v0.1.0` refreshes will be published as they complete)
- **Reference engines**: Elasticsearch `9.5.6` (tuned per official recommendations for refresh interval, bulk sizing, and shard layout), Qdrant `1.20.4`
- **Protocol parity**: Same HTTP/JSON transport, same client load generator, same document bodies and query semantics

---

## 1. Full-text indexing and HTTP search (127,284 Wikipedia articles, 1.75 GB raw)

| Metric (4 shards unless noted, `c1 p50`) | Burnish | Elasticsearch 9.5.6 |
| --- | ---: | ---: |
| Batch ingest (`all_visible_ms`) | 21,781 ms | 29,575 ms |
| Continuous NRT ingest (`all_visible_ms`) | 24,037 ms | 31,384 ms |
| Mixed ingest + concurrent search (`p50` / `p99`) | 20.8 s / 1.65 ms / 26.25 ms | 31.8 s / 4.70 ms / 35.2 ms |
| Post-shutdown disk (`batch_4s` / `batch_1s`) | 1,734 MiB / 1,588 MiB | 1,740 MiB / 1,706 MiB |
| Post-ingest RSS (`batch_4s` / `batch_1s`) | 518 MiB / 471 MiB | 1,977 MiB / 2,051 MiB |
| `empty_result` | 180 us | 261 us |
| `term_low_quantum` | 376 us | 1,623 us |
| `term_med_science` (`c1` / `c32 QPS`) | 392 us / 8,712 QPS | 711 us / 5,786 QPS |
| `term_high_history_wand` (`c1` / `c32 QPS`) | 487 us / 7,230 QPS | 607 us / 4,279 QPS |
| `and_united_states` | 841 us | 1,687 us |
| `or_4term_exact` / `or_4term_wand` | 1,000 us / 981 us | 1,498 us / 776 us |
| `sort_tb_desc` (`c1` / `c16 QPS`) | 551 us / 6,816 QPS | 1,292 us / 2,677 QPS |
| `prefix_scien` | 598 us | 1,390 us |
| `phrase0` / `phrase2_united_states` | 2,675 us / 2,677 us | 2,372 us / 2,751 us |
| `fuzzy1_histry` | 3,559 us | 3,348 us |
| `fetch_top10_source` (4 shards) | 1,198 us | 978 us |

---

## 2. Dynamic relations and cross-shard joins

Independent Python graph oracle passed 12/12 query scenarios and 4/4 mutation scenarios.

| Scenario (`burnish_4s`, `c1 p50` / `c16 QPS`) | Burnish (independent shards) | Elasticsearch 9.5.6 |
| --- | ---: | ---: |
| Static tree `1-hop` | 884 us / 2,554 QPS | 1,065 us / 3,581 QPS (Parent-Child colocated) |
| Static tree `2–10 hop` | 1,090–1,555 us | 480–950 us (Parent-Child colocated) |
| Static tree `and_not_branch` | 1,146 us / 2,130 QPS | 479 us (Parent-Child colocated) |
| Many-to-many `ecom_3hop_selective` | 1,425 us / 1,689 QPS | 6,252 us / 558 QPS (app semijoin) |
| Many-to-many `ecom_3hop_hub` | 1,173 us / 2,099 QPS | 3,651 us / 1,164 QPS (app semijoin) |
| `rag_acl_3hop` (user → group → doc → chunk) | 965 us / 2,995 QPS | 1,862 us / 1,348 QPS (app semijoin) |
| `cyclic_2hop` / `cyclic_3hop` | 1,350–2,260 us | 3,010–18,100 us (app semijoin) |
| Hub attribute update / ACL revocation | 7.45 ms / 10.18 ms (0 re-indexed) | 697 ms (12,337 docs re-indexed, denormalized) |

---

## 3. Distributed Multi-Raft (`RF=3`, loopback 3-node) and recovery

| Metric | Burnish (3-node `RF=3`) | Elasticsearch 9.5.6 (3-node `RF=3`) |
| --- | ---: | ---: |
| Bulk ingest | 5.13 s | 12.11 s |
| Read throughput (`c8`) | 9,598 QPS (`nrt`) / 4,762 QPS (`fresh`) | 1,053 QPS (NRT) |
| `SIGKILL` WAL recovery (20,250 docs, 0 loss) | 455 ms | 10,860 ms (1-node restart) |
| Leader failover write resume / rejoin | 14.1 ms / 100.4 ms | — |

---

## 4. Dense vectors (`25K × 768d`, 1-segment clustered parity)

All three engines were configured to a single segment on the same clustered 768-dimensional dataset (`--fair-1seg`) and verified against exact brute-force top-10 ground truth.

| Engine (1 segment) | Build time | RSS | Disk | `ef=32` Recall@10 / `p50` / `c8 QPS` | `ef=64` Recall@10 / `p50` / `c8 QPS` | `sel_50` Filtered Recall@10 |
| --- | ---: | ---: | ---: | --- | --- | ---: |
| Burnish FP32 | 11.54 s | 106.6 MiB | 151.2 MiB | 0.984 / 496 us / 7,172 | 1.000 / 448 us / 7,146 | 0.969 |
| ES 9.5.6 FP32 | 13.57 s | 1,722.7 MiB | 74.8 MiB | 0.975 / 3,011 us / 1,736 | 0.993 / 2,362 us / 1,618 | 0.931 |
| Qdrant 1.20.4 FP32 | 9.13 s | 898.6 MiB | 2,203.9 MiB | 0.976 / 361 us / 8,169 | 0.994 / 405 us / 7,672 | 0.836 |
| Burnish INT8 | 10.84 s | 125.4 MiB | 169.9 MiB | 0.985 / 413 us / 7,956 | 1.000 / 399 us / 8,008 | 0.973 |
| ES 9.5.6 INT8 | 14.06 s | 2,416.9 MiB | 93.5 MiB | 0.922 / 4,211 us / 1,674 | 0.936 / 2,337 us / 1,654 | 0.900 |
| Qdrant 1.20.4 INT8 | 7.74 s | 968.9 MiB | 2,278.6 MiB | 0.970 / 338 us / 8,065 | 0.997 / 254 us / 8,412 | 0.788 |

---

## 5. Aggregations (100,000 documents)

| Aggregation (`c1 p50` / `c8 QPS`) | Burnish | Elasticsearch 9.5.6 |
| --- | ---: | ---: |
| `terms_low_card` | 377 us / 6,480 QPS | 1,279 us / 3,866 QPS |
| `terms_med_card` | 703 us / 2,896 QPS | 5,985 us / 249 QPS |
| `composite_cat_region` | 484 us / 5,198 QPS | 2,163 us / 1,196 QPS |
| `date_histogram_month` | 546 us / 4,385 QPS | 1,307 us / 1,950 QPS |
| `cardinality_hll` | 847 us / 2,290 QPS | 1,537 us / 1,145 QPS |
| `stats_price` / `histogram_price` | 691 us / 706 us | 1,298 us / 1,573 us |
| `percentiles_price` | 3,068 us / 449 QPS | 4,859 us / 466 QPS |
| `terms_high_card` (20K buckets, exact default) | 2,843 us / 515 QPS | — |
| `terms_high_card` (20K buckets, `shard_size=40` approx) | 621 us / 3,670 QPS | 1,671 us / 1,440 QPS |

---

## Where Burnish is currently behind

- **Dedicated vector DB build & single-query latency**: Qdrant builds a single-segment HNSW graph faster (`7.74–9.13 s` vs `10.84–11.54 s`) and has lower single-query INT8 latency at `ef=64` (`254 us` vs `399 us`), though it uses ~8× more RAM and ~13× more disk in this test.
- **Stored source fetch and some text queries**: On 4 shards, Elasticsearch is slightly faster on `fetch_top10_source` (`978 us` vs `1,198 us`), `phrase0` (`2,372 us` vs `2,675 us`), `or_4term_wand` (`776 us` vs `981 us`), and `fuzzy1` (`3,348 us` vs `3,559 us`).
- **Exact high-cardinality terms by default**: Burnish computes exact counts across all 20K buckets by default (`2,843 us`), which is slower than Elasticsearch's default approximate `shard_size=40` cutoff (`1,671 us`). Opting into `shard_size=40` in Burnish drops latency to `621 us`, with `other_docs_exact=false` reported explicitly.
- **Static colocated parent-child trees**: When all parent and child documents can be pinned to a single shard via `routing=root_id`, Elasticsearch Parent-Child handles 2–10 hop traversals faster (`0.48–0.95 ms`) than Burnish's independently sharded cross-shard join (`1.09–1.56 ms`).

## What is not yet measured

These runs were performed on a single 16 GiB macOS machine. The following environments need dedicated hardware before drawing conclusions:

- **1M to 100M documents and disk-bound I/O**: Workloads where index size exceeds RAM and storage I/O dominates.
- **Linux `cgroup v2` resource isolation**: Strict `memory.max` / `cpu.max` caps and cold page-cache drops on Linux kernels (`epoll`/`io_uring`/`fdatasync`).
- **Physically separated 3+ node LAN clusters**: Real network RTT, packet loss, and partition injection (`tc netem`) instead of loopback.
- **Large-scale 768d+ vectors (`1M–10M` vectors)**: Memory and build scaling well beyond 25K vectors.
- **Long-duration soak runs (6–24 hours)**: Memory stability, compaction debt, and WAL/CSR growth under sustained mixed load.

## Reproducing locally

All P2–P5 scripts and verification oracles are in [`tools/performance/`](../tools/performance/) (`p2_http/`, `p3_relations/`, `p4_distributed/`, `p5_vec_hybrid_agg/`). See [`tools/performance/README.md`](../tools/performance/README.md) for setup and commands.
