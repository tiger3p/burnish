<p align="left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/burnish/burnish-logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/brand/burnish/burnish-logo-light.svg">
    <img alt="Burnish" src="assets/brand/burnish/burnish-logo-light.svg" height="44">
  </picture>
</p>

[![CI](https://github.com/tiger3p/burnish/actions/workflows/ci.yml/badge.svg)](https://github.com/tiger3p/burnish/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT%20%2B%20PolyForm--Shield--1.0.0-blue.svg)](LICENSING.md)
[![Zig](https://img.shields.io/badge/zig-0.17.1-f7a41d.svg)](mise.toml)

**English** | [한국어](README.ko.md)

**Burnish** is a distributed Multi-Raft search, vector, and multi-hop relational join engine written in Zig, built on the pure-Zig [**Wimble**](https://github.com/tiger3p/wimble) search kernel.

It lets you query full-text, dense/sparse/multi-vector embeddings, and cross-shard entity relations at a single HLC snapshot, with in-engine reranker plugins, 1-RTT related-entity hydration, and a built-in React Admin Console & Query Playground in one native binary.

*(If you only need a single-shard embedded search engine without a server—usable from Python, CLI, MCP, C, or Zig—[Wimble](https://github.com/tiger3p/wimble) is available on its own.)*

---

## Example: multi-hop search in one request

Consider an authorization or RAG graph spread across shards:

```text
user ──member_of──▶ group ◀──allowed_groups── document ◀──in_document── chunk
```

A single `POST /v1/search` request can filter chunks through a 3-hop cross-shard relation, combine global BM25 and dense HNSW vectors with RRF, and include parent document fields in one round trip at one Hybrid Logical Clock (`HLC`) snapshot:

```json
{
  "kinds": ["chunk"],
  "filter": {
    "relation": {
      "field": "in_document", "direction": "outgoing", "targets": ["document"],
      "where": {
        "relation": {
          "field": "allowed_groups", "direction": "outgoing", "targets": ["group"],
          "where": {
            "relation": {
              "field": "member_of", "direction": "incoming", "targets": ["user"],
              "where": { "term": { "field": "handle", "value": "alice" } }
            }
          }
        }
      }
    }
  },
  "retrieve": {
    "branches": [
      { "lexical": { "match": { "field": "text", "text": "storage forecast" } }, "size": 20 },
      { "vector": { "field": "embedding", "nearest": { "dense": [0.12, 0.88, -0.31, 0.05] } }, "size": 20 }
    ],
    "fuse": { "rrf": 60.0 },
    "size": 20
  },
  "include": {
    "doc": { "field": "in_document", "targets": ["document"], "limit": 1, "source": ["title", "classification"] }
  },
  "mode": "fresh",
  "source": true,
  "limit": 10
}
```

When Alice's group membership changes, a single `PATCH /v1/entities/user/alice` updates the relation without re-indexing chunks, and the next `mode: "fresh"` search sees the update immediately. A runnable walkthrough is in [`examples/rag-acl/demo.mjs`](examples/rag-acl/demo.mjs).

---

## Benchmarks (summary)

Measured on **Burnish `v0.3.1`** (`ReleaseFast`, Apple M1 16 GiB, local NVMe, `st_blocks` real disk usage, symmetric live/post-restart RSS, independent oracle verified).

| Workload | Burnish `v0.3.1` | Reference engine |
| --- | ---: | ---: |
| 3-hop RAG ACL cross-shard join (`rag_acl_3hop`, 4 shards, `c1 p50`) | **984 us** (`2,807 QPS`) | ES 9.5.6 App Semijoin `2,233 us` · ES Denorm `572 us` |
| Dynamic hub update / ACL revocation (no re-indexing) | **6.53 ms / 10.04 ms** (`1` write, `0` re-indexed) | ES Denorm `756.6 ms` (`12,337` re-indexed) / `99.5 ms` (`500`) |
| HTTP full-text search (`term_med_science`, 127K Wikipedia, 4 shards) | **421 us / 7,837 QPS** | ES 9.5.6 `740 us / 5,261 QPS` |
| Post-ingest RSS (`batch_4s`, 127K Wikipedia, 1.75 GB raw) | **469 MiB** | ES 9.5.6 `2,322 MiB` |
| Dense vector INT8 (`25K × 768d`, `ef=64` / `sel_50` filtered R@10) | **414 us** · R@10 `1.000` · `sel_50` **`0.974`** (RSS `233 / 126 MiB`) | Qdrant 1.21.0 `288 us` · `0.995` · `sel_50` `0.835` (`497 / 370 MiB`) |
| Aggregations (`terms_med_card` / `date_histogram_month`, 100K docs) | **824 us / 554 us** | ES 9.5.6 `5,800 us / 1,505 us` |
| 3-node `RF=3` `SIGKILL` WAL replay / leader failover | **444 ms** (0 loss, incl. boot) / **14.8 ms** write resume | — |

**Where Burnish trails**: Static denormalized single-index reads (`rag_acl_3hop` `572 us`) and colocated Parent-Child trees (ES), concurrent bulk-ingest search tail `p99` (`162 ms` vs ES `39.5 ms`), and unfiltered vector build & single-query latency (Qdrant `6.8–7.4 s` / `288–368 us`). Full tables, schema notes, and unmeasured ranges are in [`docs/benchmarks.md`](docs/benchmarks.md).

---

## What Burnish focuses on

Burnish is designed for live entity graphs where full-text search, vectors, and relational filters change concurrently:

- **Single native Zig binary**: Runs as one node for local development or a Multi-Raft cluster for high availability, with an embedded React Admin Console and Query Playground included out of the box.
- **Cross-shard dynamic relations**: Fixed-hop `DenseReverse CSR` joins, `OR(BM25, relation)`, relation score reductions, 1-RTT recursive `include`, and automatic reconnection when a deleted target is recreated under the same key.
- **Unified search and lightweight partial updates**: Global BM25, dense HNSW (`FP32` / `scalar8` / `binary`), sparse WAND, MUVERA multi-vector (`multi_dense`) with exact SIMD MaxSim rescoring, hybrid RRF, atomic numeric `PATCH inc`, and Wimble copy-on-write `ValueImage` column-only `PATCH` without re-tokenizing text or rebuilding HNSW graphs.
- **In-engine plugins**: C ABI v1 query/reranker plugins and C ABI v1 external multilingual tokenizer plugins.

Areas deliberately left out of scope:
- Unbounded recursive graph traversals (`1..*` shortest path, cycle detection, PageRank). Burnish handles fixed-hop relational DAG joins.
- Log/metrics ingestion pipelines and dashboarding stacks.
- Single-shard in-process embedding without a server. Use [Wimble](https://github.com/tiger3p/wimble) directly for that.

---

## Consistency and storage

- **Multi-Raft consensus**: Each node runs a `Meta-Raft` group (cluster topology, collections, schemas, IAM ledger) alongside per-shard `Shard-Raft` groups sharing one segmented `SharedWal`.
- **HLC snapshot reads**: Queries pick `"nrt"` (closed-timestamp read), `"fresh"` (barrier at current leader HLC), or `{"at_least": ...}` (read-your-writes token) so lexical stats, vectors, relations, aggregations, and pagination stay consistent on one timestamp.
- **Single-copy storage and restart**: Canonical bodies are stored once in `BodyStore` (`BRBODY02`, optional XChaCha20-Poly1305 encryption at rest) rather than duplicated inside Wimble segments. `BRIMAGE7` checkpoints support warm restart, and WAL replay recovers from unclean crashes.
- **Online elasticity and input isolation**: Supports online shard split/merge, 4:1 geometric LSM dense-vector compaction during sustained bulk writes, and per-document HTTP `400` validation errors without fencing healthy shards.

---

## Getting started

### 1. Install and launch in one command (macOS & Linux)

**Homebrew (`macOS arm64`, `Linux x86_64 / arm64`):**

```sh
brew install tiger3p/tap/burnish
BURNISH_ADMIN_PASSWORD='ChangeMe!2026' burnish up
```

*(If Homebrew prompts to trust the third-party tap, run `brew trust tiger3p/tap` once. You can also run it in the background with `brew services start burnish`.)*

**Shell installer (`~/.local`):**

```sh
curl -fsSL https://raw.githubusercontent.com/tiger3p/burnish/main/scripts/install.sh | sh
BURNISH_ADMIN_PASSWORD='ChangeMe!2026' ~/.local/bin/burnish up
```

*(Linux binaries use the system `libssl3`; macOS binaries require OpenSSL 3 via `brew install openssl@3`.)*

**Container (`Docker`, prebuilt `amd64` / `arm64` image):**

```sh
docker run --rm -p 8080:8080 \
  -e BURNISH_ADMIN_PASSWORD='ChangeMe!2026' \
  ghcr.io/tiger3p/burnish:latest
```

**Python client (`burnish-client`, prebuilt wheel with bundled `libburnish_client`):**

```sh
pip install burnish-client
```

**MCP server (`burnish-mcp` for Claude / Cursor):**

```sh
npx -y burnish-mcp
```

`burnish up` initializes `./burnish-data` (internal ECDSA P-256 TLS certificates and `client.json` for the native TLS SDK/cluster port `127.0.0.1:9000`, plus `burnish.yaml`) and starts the node, bundled `bmo-ko` tokenizer plugin, local REST API, and built-in React **Admin Console & Query Playground** at **`http://127.0.0.1:8080/`** (`admin` / `ChangeMe!2026`; pass `--no-auth` for open local HTTP testing). The embedded console includes a collection/schema browser, interactive JSON Query Playground, cluster health view, and IAM management:

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/console-playground-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/console-playground-light.png">
    <img alt="Burnish built-in Admin Console and Query Playground running a 3-hop RAG ACL hybrid query" src="assets/console-playground-light.png" width="100%">
  </picture>
</p>

### 2. Connect from Python (`burnish-client`)

After `burnish up`, connect directly over the native TLS protocol using the generated `./burnish-data/client.json` (see [`bindings/python/README.md`](bindings/python/README.md)):

```python
from burnish_client import Client

with Client.from_client_json("burnish-data") as client:
    client.put("notes", "n1", {"fields": {"title": "Distributed Multi-Raft search in Zig"}})
    doc = client.get_entity("notes", "n1")
    hits = client.search({
        "kinds": ["notes"],
        "retrieve": {"lexical": {"match": {"field": "title", "text": "zig"}}},
        "mode": "fresh",
    })
```

### 3. Or use REST (`curl`) — create a collection, write, increment, and search

```sh
# Login and grab a bearer token
TOKEN=$(curl -sS -X POST http://127.0.0.1:8080/v1/auth/login \
  -H 'content-type: application/json' \
  -d '{"username":"admin","password":"ChangeMe!2026"}' | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')

# Create a collection
curl -sS -X PUT http://127.0.0.1:8080/v1/collections/articles \
  -H "authorization: Bearer ${TOKEN}" \
  -H 'content-type: application/json' \
  -d '{
    "fields": [
      {"name": "title", "type": "text", "indexed": true, "stored": true},
      {"name": "views", "type": "u64", "fast": true, "filter_index": true, "stored": true}
    ]
  }'

# Insert a document
curl -sS -X PUT http://127.0.0.1:8080/v1/entities/articles/a1 \
  -H "authorization: Bearer ${TOKEN}" \
  -H 'content-type: application/json' \
  -d '{"fields":{"title":"Distributed Multi-Raft search in Zig","views":10}}'

# Atomic numeric increment (column-only COW ValueImage path)
curl -sS -X PATCH http://127.0.0.1:8080/v1/entities/articles/a1 \
  -H "authorization: Bearer ${TOKEN}" \
  -H 'content-type: application/json' \
  -d '{"inc":{"views":1}}'

# Search
curl -sS -X POST http://127.0.0.1:8080/v1/search \
  -H "authorization: Bearer ${TOKEN}" \
  -H 'content-type: application/json' \
  -d '{"kinds":["articles"],"query":{"match":{"field":"title","text":"zig"}},"source":true}'
```

### 4. 3-node Multi-Raft cluster

```sh
BURNISH_ADMIN_PASSWORD='ChangeMe!2026' docker compose up -d --build
```

---

## Clients, plugins, and deployment

| Category | Included in this repository |
| --- | --- |
| **Client SDKs and bindings** | Native TLS Zig SDK (`src/client.zig`), C ABI (`libburnish_client`, [`include/burnish_client.h`](include/burnish_client.h)), [Python](bindings/python/), [TypeScript](bindings/typescript/) |
| **Gateways and tooling** | Standalone REST/JSON gateway (`burnish-http`), embedded React/TS Admin Console & Query Playground (`ui/`), MCP server ([`tools/mcp/`](tools/mcp/)) |
| **Plugin ABIs** | In-engine C ABI v1 query/reranker plugins ([`include/burnish_plugin.h`](include/burnish_plugin.h)), C ABI v1 external tokenizer plugins ([`include/wimble_tokenizer_plugin.h`](include/wimble_tokenizer_plugin.h)), optional Korean `bmo-ko` plugin ([`plugins/bmo-ko/`](plugins/bmo-ko/)) |
| **Deployment** | [`Dockerfile`](Dockerfile), 3-node [`docker-compose.yml`](docker-compose.yml), Kubernetes Helm chart ([`deploy/helm/burnish/`](deploy/helm/burnish/)), systemd units ([`deploy/systemd/`](deploy/systemd/)) |

---

## Current boundaries (`v0.3.1`)

- **Pre-1.0 formats and APIs**: On-disk formats (`BRWAL`, `BRBODY`, `BRIMAGE`, `BRCSR`), wire frames, and HTTP/DSL specs may change before `v1.0.0`.
- **Memory-resident relation graphs and join budgets**: Active reverse relation CSR indices stay in RAM for millisecond latency, and single-hop supernode fanouts above the configured SIP/work budget (`max_sip_keys = 1_000_000`) fail closed with `QueryTooComplex`. Under `BREAT002` at-rest encryption, `BodyStore`, `WAL`, `BRBLK003` maps, and all Wimble segment, column, COW overlay, spatial, filter-index, and vector files (`.vector`, `.hnsw`, `.vextra` — dense HNSW, quantized, sparse, and MUVERA multi-vector) stream through the bounded 64 KiB AEAD chunk cache with zero anonymous mappings (`max_anon_map_bytes = 1` verified). Plaintext vector fields also support opt-in `vector_index.on_disk = true` block paging, while 100M+ pure disk-resident ANN graphs remain outside the current scope.
- **Native plugin trust boundary**: C ABI query/reranker and tokenizer plugins run in-process (`dlopen`) for sub-millisecond hot-path overhead; load only operator-trusted binaries (see [`SECURITY.md`](SECURITY.md)).
- **Large-scale field validation**: Single-node, loopback multi-node, deterministic Raft simulation (`test-raft-dst`), and Wikipedia/relational/vector benchmarks are tested regularly (see [`docs/benchmarks.md`](docs/benchmarks.md)), while large physical LAN clusters still need more field validation.
- **Build requirements**: Targets **Zig `0.17.1`** ([`mise.toml`](mise.toml)) and **OpenSSL 3**.

---

## Building and testing from source

```sh
zig build                                    # Build burnish, burnish-http, libburnish_client
zig build test-product-unit --summary all    # Unit and architectural invariant tests
zig build test-client --summary all          # Native SDK, HTTP gateway, and C ABI tests
zig build test-product-e2e --summary all     # Live multi-node, HTTP, and C plugin E2E suites
zig build test-raft-dst -Dseeds=100 -Dhost-seeds=32
```

---

## Documentation and benchmarks

- [`docs/benchmarks.md`](docs/benchmarks.md) ([한국어](docs/benchmarks.ko.md)): Full-text, relational join, Multi-Raft, vector, and aggregation measurements, areas behind, and unmeasured limits
- [`ARCHITECTURE.md`](ARCHITECTURE.md): System layers, Multi-Raft/HLC, Wimble integration, and source map
- [`docs/QUICKSTART.md`](docs/QUICKSTART.md) · [`docs/RUN.md`](docs/RUN.md): Cluster setup, `burnish.yaml`, TLS, IAM, backups, encryption, and metrics
- [`docs/design/query-dsl.md`](docs/design/query-dsl.md): Query DSL (lexical, vector, hybrid, relations, scoring, aggregations)
- [`docs/architecture/multiraft.md`](docs/architecture/multiraft.md) · [`docs/contracts/client.md`](docs/contracts/client.md)
- [`CHANGELOG.md`](CHANGELOG.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`SECURITY.md`](SECURITY.md)

Feedback, issue reports, and contributions are welcome. See [`CONTRIBUTING.md`](CONTRIBUTING.md).

*Development note: Built with AI coding assistance; design decisions, tests, and benchmarks are reviewed and run by the author.*

---

## License

Dual-licensed along the client/server boundary (enforced automatically by `src/product/architecture_guard_test.zig`):

- **MIT**: `src/runtime/`, `src/protocol/`, `src/net/`, `src/sdk/`, `src/client.zig`, `src/c_client/`, `include/`, `bindings/`, `plugins/bmo-ko/`, and the external [`tiger3p/wimble`](https://github.com/tiger3p/wimble) kernel.
- **PolyForm-Shield-1.0.0**: `src/product/`, `src/cli/`, `src/http_gateway/`, `ui/` (free for internal and SaaS backend use at any scale; commercial license required only to sell Burnish itself as a competing search/DBaaS product).

See [`LICENSING.md`](LICENSING.md), [`LICENSE`](LICENSE), and [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
