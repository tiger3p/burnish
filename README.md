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

Burnish is a distributed Multi-Raft search and entity engine written in Zig, built on top of the pure-Zig [**Wimble**](https://github.com/tiger3p/wimble) search kernel.

In a single HLC snapshot, Burnish runs full-text search, dense/sparse vector retrieval, cross-shard multi-hop relational joins, in-engine reranker plugins, and 1-RTT recursive hydration — without JVM heap tuning or synchronizing 3–4 separate databases.

*(Looking for a single-shard embedded Zig library instead of a distributed server? Use [Wimble](https://github.com/tiger3p/wimble) directly.)*

---

## Why I built Burnish

Many real search workloads are not just "search flat JSON documents":
- An e-commerce catalog needs `product → seller → brand → policy` filtering when a seller or policy changes live.
- A RAG or memory engine needs `user → group → document → chunk` ACL joins, dense + sparse vectors, lexical search, and custom reranking at one consistent timestamp.

Solving that with existing stacks usually means gluing Elasticsearch + a vector DB + a graph/relational store + a separate reranker service, then living with denormalization storms and cross-store consistency drift.

Burnish combines **Multi-Raft durability**, **HLC snapshot isolation**, **cross-shard `DenseReverse CSR` multi-hop joins**, and **Wimble's pure-Zig indexing/vector core** into one native binary with an embedded Admin Console.

---

## What it supports

| Area | Capabilities |
| --- | --- |
| **Consensus & durability** | Pure-Zig Meta-Raft + per-shard Shard-Raft, shared segmented WAL (`SharedWal`), Hybrid Logical Clocks (HLC), Closed Timestamps, crash recovery, `BRIMAGE7` warm restart, online shard split/merge |
| **Search, vectors & columns** | Global exact BM25, Block-Max WAND, dense HNSW (`FP32`/`scalar8`/`binary`) + sparse WAND + hybrid RRF, declarative scoring/decay expressions, typed columns & aggregations, atomic numeric `PATCH inc`, Wimble COW `ValueImage` column-only `PATCH` (zero re-tokenization / zero HNSW rebuild) |
| **Dynamic relations & joins** | Cross-shard N-hop joins (`DenseReverse CSR`), `OR(BM25, relation)` + relation scoring, 1-RTT recursive `include` hydration, target-absent & delete/recreate key reconnection |
| **Plugins & multilingual analysis** | C ABI v1 in-engine query/reranker plugins ([`include/burnish_plugin.h`](include/burnish_plugin.h)), C ABI v1 external tokenizer plugins ([`include/wimble_tokenizer_plugin.h`](include/wimble_tokenizer_plugin.h)), optional bundled Korean `bmo-ko` plugin (`plugins/bmo-ko/`), plus Wimble's built-in multilingual pipeline |
| **Operations & security** | Zero-config bootstrap + embedded React/TS Admin Console, native TLS/mTLS + IAM/RBAC, at-rest XChaCha20-Poly1305 encryption, content-addressed incremental backups, Prometheus `/metrics`, `/livez`, `/readyz` |
| **Clients & deployment** | Native TLS Zig SDK (`burnish_client`), standalone REST/JSON gateway (`burnish-http`), `libburnish_client` C ABI + Python/TypeScript bindings, MCP server (`tools/mcp/`), Docker, 3-node Compose, Kubernetes Helm, systemd |

For internal design and component boundaries, see [`ARCHITECTURE.md`](ARCHITECTURE.md).

---

## Limitations (`v0.1.0`)

Before using Burnish in production, keep these current boundaries in mind:

- **Pre-1.0 formats & APIs**: On-disk storage formats (`BRWAL`, `BRBODY`, `BRIMAGE`, `BRCSR`), wire frames, and HTTP/DSL endpoints may change before `v1.0.0`.
- **Scale validation**: Single-node, loopback multi-node, Raft deterministic simulation (`test-raft-dst`), and real Wikipedia/relational/vector workloads are tested continuously, but large physical multi-node LAN clusters and 100M+ disk-bound workloads still need broader field validation.
- **Zig version**: Targets **Zig `0.17.1`** ([`mise.toml`](mise.toml)) and **OpenSSL 3**.
- **Licensing**: Client SDKs, wire protocol, C ABI, bindings, plugins, and Wimble are **MIT**; the Burnish distributed server, CLI, HTTP gateway, and Admin Console are **PolyForm-Shield-1.0.0** (free for internal and SaaS backend use at any scale; commercial license required only to sell Burnish itself as a competing DBaaS/search engine — see [`LICENSING.md`](LICENSING.md)).

---

## Quick start (Docker)

### Single container (node + HTTP API + Admin Console)

```sh
docker build -t burnish:latest .
docker run --rm -p 8080:8080 \
  -e BURNISH_ADMIN_PASSWORD='ChangeMe!2026' \
  burnish:latest
```

Open **`http://127.0.0.1:8080/`** in your browser and sign in with `admin` / `ChangeMe!2026` to create collections, ingest data, run queries, and monitor shards.

*(To skip bundling the optional `bmo-ko` Korean model weights for a smaller image: `docker build --build-arg WITH_BMO_KO=false -t burnish:latest .`)*

### 3-node HA Multi-Raft cluster

```sh
BURNISH_ADMIN_PASSWORD='ChangeMe!2026' docker compose up -d --build
```

### Quick HTTP API example

```sh
# 1. Obtain a bearer token
TOKEN=$(curl -sS -X POST http://127.0.0.1:8080/v1/auth/login \
  -H 'content-type: application/json' \
  -d '{"username":"admin","password":"ChangeMe!2026"}' | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')

# 2. Create a collection
curl -sS -X POST http://127.0.0.1:8080/v1/collections \
  -H "authorization: Bearer ${TOKEN}" \
  -H 'content-type: application/json' \
  -d '{
    "name": "articles",
    "fields": [
      {"name": "title", "type": "text", "indexed": true, "stored": true},
      {"name": "views", "type": "u64", "fast": true, "filter_index": true, "stored": true}
    ]
  }'

# 3. Insert a document and atomically increment `views` (column-only COW PATCH)
curl -sS -X PUT http://127.0.0.1:8080/v1/collections/articles/docs/a1 \
  -H "authorization: Bearer ${TOKEN}" \
  -H 'content-type: application/json' \
  -d '{"fields":{"title":"Distributed Multi-Raft search in Zig","views":10}}'

curl -sS -X PATCH http://127.0.0.1:8080/v1/collections/articles/docs/a1 \
  -H "authorization: Bearer ${TOKEN}" \
  -H 'content-type: application/json' \
  -d '{"inc":{"views":1}}'

# 4. Search
curl -sS -X POST http://127.0.0.1:8080/v1/collections/articles/search \
  -H "authorization: Bearer ${TOKEN}" \
  -H 'content-type: application/json' \
  -d '{"query":{"match":{"field":"title","text":"zig"}},"source":true}'
```

---

## Building from source

Requires **Zig `0.17.1`** and **OpenSSL 3** (`pkg-config`, `libssl`, `libcrypto`).

```sh
# Build burnish, burnish-http, and libburnish_client into zig-out/
zig build

# Fast unit & architectural invariant tests
zig build test-product-unit --summary all

# Client SDK, wire protocol, HTTP gateway, and C ABI tests
zig build test-client --summary all

# Live multi-node, HTTP gateway, and C plugin E2E tests
zig build test-product-e2e --summary all

# Deterministic Multi-Raft + SharedWal + HLC simulation
zig build test-raft-dst -Dseeds=100 -Dhost-seeds=32
```

---

## Documentation

- [`ARCHITECTURE.md`](ARCHITECTURE.md) — system layers, Multi-Raft/HLC, Wimble integration, and source map
- [`docs/QUICKSTART.md`](docs/QUICKSTART.md) — single-node Docker, 3-node Compose, Helm, and Admin Console guide
- [`docs/RUN.md`](docs/RUN.md) — configuration (`burnish.yaml`), TLS, IAM, backups, encryption, and metrics
- [`docs/design/query-dsl.md`](docs/design/query-dsl.md) — full query DSL (full-text, vectors, joins, scoring, aggregations)
- [`docs/architecture/multiraft.md`](docs/architecture/multiraft.md) — Multi-Raft consensus and shard lifecycle
- [`docs/contracts/client.md`](docs/contracts/client.md) · [`bindings/`](bindings/) — native protocol, C ABI, Python, and TypeScript clients
- [`CHANGELOG.md`](CHANGELOG.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`SECURITY.md`](SECURITY.md)

---

## License

Dual-licensed cleanly along the client/server architectural boundary (enforced automatically by `src/product/architecture_guard_test.zig`):

- **MIT**: `src/runtime/`, `src/protocol/`, `src/net/`, `src/sdk/`, `src/client.zig`, `src/c_client/`, `include/`, `bindings/`, `plugins/bmo-ko/`, and the external [`tiger3p/wimble`](https://github.com/tiger3p/wimble) kernel.
- **PolyForm-Shield-1.0.0**: `src/product/`, `src/cli/`, `src/http_gateway/`, `ui/`.

See [`LICENSING.md`](LICENSING.md), [`LICENSE`](LICENSE), and [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) for details.
