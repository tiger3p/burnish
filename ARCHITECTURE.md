# Burnish Architecture

Burnish layers a Multi-Raft distributed state machine, HLC snapshot coordinator, cross-shard relational join engine, and native/HTTP gateways on top of the standalone pure-Zig [**Wimble**](https://github.com/tiger3p/wimble) search kernel.

---

## 1. Layered Overview

```text
Clients (Zig SDK · C ABI · Python · TypeScript · MCP · Admin Console SPA)
   │
   ├── HTTP/JSON ──▶ burnish-http (consumes ONLY burnish_client, zero server imports)
   │
   └── Native TLS (`BRC\0` wire frames) ──▶ ClusterNode Gateway (RBAC · Audit · Metrics)
                                               │
            ┌──────────────────────────────────┴──────────────────────────────────┐
            ▼                                                                     ▼
   Meta-Raft Group (cluster topology,                                  N x Shard-Raft Groups
   collections, schemas, IAM ledger)                                   (data partitions, HLC cut)
            │                                                                     │
            └─────────────── Shared Segmented WAL (`SharedWal`) ──────────────────┘
                                               │
                                               ▼
                                  ShardWorker / ShardIndexer
                    ┌──────────────────────────┼──────────────────────────┐
                    ▼                          ▼                          ▼
           Single-SSOT BodyStore      Wimble Kernel (`wimble_kernel`)   DenseReverse CSR
             (`BRBODY02`, AEAD)      (Inverted · HNSW · COW ValueImage)  (`BRCSR002` joins)
```

---

## 2. Core Design Decisions

- **Single-SSOT Storage (`BodyStore` + Wimble)**: Canonical entity payloads live once in `BodyStore` (`BRBODY02`, optional XChaCha20-Poly1305 encryption at rest). Wimble segments strip duplicate `.store` fields except non-analyzed JSON, avoiding double storage of large text and vector payloads.
- **Multi-Raft + HLC Snapshot Isolation**: Every node hosts a Meta-Raft group and local Shard-Raft groups sharing one `SharedWal`. Reads pin a Hybrid Logical Clock (`HLC`) timestamp against closed timestamps, guaranteeing consistent multi-shard global BM25 statistics and multi-hop joins without locking writers.
- **Column-Only COW `PATCH` (`ValueImage`)**: Atomic numeric `inc` and `set`/`clear` edits on `canUpdateColumn()` fields (or pure relation/TTL edits) update Wimble's copy-on-write `ValueImage` in place — zero text re-tokenization, zero HNSW rebuild, and zero new segment creation.
- **4:1 Geometric Dense-Vector Compaction**: Online compaction merges small delta cohorts without touching a large HNSW base until accumulated deltas reach `>= 25%` (preventing $O(N^2)$ rebuild cascades during bulk migration), while sustained write quiescence converges multiple HNSW graphs into one.
- **Cross-Shard Dynamic Relations (`DenseReverse CSR`)**: Outgoing references replicate reverse edges asynchronously across shard boundaries with generation/incarnation tracking, supporting `OR(BM25, relation)`, N-hop traversal, target-absent creation, delete-and-recreate reconnection, and 1-RTT recursive `include` hydration.
- **Strict Module & License Isolation**:
  - `wimble` is consumed as an external pure-Zig MIT dependency (`build.zig.zon`).
  - `src/http_gateway/` and `src/c_client/` import only `burnish_client` (`src/product/architecture_guard_test.zig` enforces this automatically).
  - MIT client/runtime/protocol layers never import PolyForm-Shield server layers.

---

## 3. Directory Map

```text
src/
├── main.zig            `burnish` server & CLI entrypoint
├── client.zig          Official native TLS SDK entrypoint (`burnish_client`, MIT)
├── cli/                `serve`, `remote`, `admin`, `admin-reset-password`
├── http_gateway/       Standalone REST/JSON gateway (`burnish-http`, consumes only `burnish_client`)
├── c_client/           C ABI shared library (`libburnish_client`, MIT)
├── sdk/                Native TLS client, multi-seed failover, query/DSL builders (MIT)
├── protocol/           Pure wire types, `BRC\0` framing, and value codecs (MIT)
├── net/                Non-blocking sockets and TLS byte channels (MIT)
├── runtime/            Environment lifetimes, cooperative executor, kqueue/epoll reactor, budgets (MIT)
└── product/            Distributed Multi-Raft engine (PolyForm-Shield-1.0.0)
    ├── consensus/      Pure-Zig Raft state machine
    ├── host/           RaftHost (Meta-Raft + N Shard-Raft)
    ├── journal/        SharedWal, HLC, ClosedTimestamp
    ├── cluster/        ClusterNode, MetaState, ShardWorker, HLC search/joins, split/merge, backup, IAM
    ├── shard/          ShardEngine, ShardState, BodyStore (`BRBODY02`), ShardIndexer
    ├── read/           Immutable Generation, RunMap, DenseReverse CSR (`BRCSR002`), Anchor
    ├── query/          Distributed join planner, fragment execution, reranker & plugin loaders
    ├── analysis/       External C ABI v1 tokenizer plugin loader
    ├── storage/        `BRBLK003`, `BRLSM`, `BRIMAGE7` warm restart, at-rest AEAD cipher, zstd
    ├── backup/         Content-addressed incremental backup repository (`BRBCK001`)
    ├── gateway/        Native TLS ingress, RBAC, audit/observability logs, Prometheus `/metrics`
    ├── native/         Product-owned Wimble execution units (`Lane`, `Part`, `Image`)
    ├── source/         Schema metadata, canonical document/patch codecs
    └── transport/      Peer RPC wire framing (`BRWIRE02`)
ui/                     Admin Console (React + TypeScript + Vite SPA, zero Node.js at runtime)
plugins/bmo-ko/         Optional Korean morphological tokenizer plugin (`tiger3p/bmo-ko`)
bindings/               C, Python, and TypeScript client bindings
include/                Public C headers (`burnish_client.h`, `burnish_plugin.h`, `wimble_tokenizer_plugin.h`)
deploy/                 Docker Compose, Kubernetes Helm chart, systemd units
tools/                  MCP server (`mcp/`), benchmark harnesses (`performance/`, `wiki/`)
docs/                   Quickstart, operations, Multi-Raft architecture, query DSL, and protocol contracts
```
