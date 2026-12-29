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

**Burnish** is a distributed Multi-Raft search, vector, and multi-hop relational join engine written in Zig, powered by the pure-Zig [**Wimble**](https://github.com/tiger3p/wimble) search kernel.

Search full-text, dense/sparse vectors, and dynamic cross-shard entity graphs at one consistent HLC snapshot — with in-engine reranker plugins, 1-RTT recursive hydration, and an embedded Admin Console in a single native binary.

*(Only need a single-shard embedded Zig library instead of a distributed server? Use [Wimble](https://github.com/tiger3p/wimble) directly.)*

---

## One query, one snapshot, zero glue code

Consider a real-world RAG or authorization graph distributed across shards:

```text
user ──member_of──▶ group ◀──allowed_groups── document ◀──in_document── chunk
```

In Burnish, a single `POST /v1/search` filters chunks through a **3-hop cross-shard ACL join**, fuses **global BM25 + dense HNSW vectors via RRF**, and **hydrates parent documents in 1-RTT** — all pinned to one Hybrid Logical Clock (`HLC`) snapshot:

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

When Alice is added to or removed from a group, you send **one** `PATCH /v1/entities/user/alice` — **zero chunk re-indexing**, and the next `mode: "fresh"` query reflects the permission change immediately. See the runnable demo in [`examples/rag-acl/demo.mjs`](examples/rag-acl/demo.mjs).

---

## How Burnish differs from other engines

Burnish is not trying to be a drop-in Elasticsearch clone. Here is where it fits honestly:

| Dimension | Burnish | Elasticsearch / OpenSearch | Qdrant | Vespa |
| --- | --- | --- | --- | --- |
| **Runtime & footprint** | Single native Zig binary, zero JVM | JVM cluster (heap + GC tuning) | Native Rust binary | Large Java/C++ distributed stack |
| **Cross-shard dynamic relations** | Native N-hop `DenseReverse CSR` joins, `OR(BM25, rel)`, 1-RTT `include`, target delete/recreate reconnect | Denormalization or same-shard `join`/Parent-Child routing limits | Payload filtering only (no multi-hop joins) | Parent-child global docs / tensors |
| **Consistency & snapshots** | Multi-Raft quorum + HLC snapshot isolation + global exact BM25 | Primary-backup replication, shard-local BM25 by default | Raft metadata + async shard replication | Content cluster eventual/bucket sync |
| **Updates & column mutations** | Atomic numeric `PATCH inc` + Wimble COW `ValueImage` (0 re-tokenization / 0 HNSW rebuild) | Full document re-index on update | Payload updates + vector segments | Partial document updates |
| **In-engine extensibility** | C ABI v1 reranker/query plugins + C ABI v1 multilingual tokenizer plugins | Painless / Java plugins | Scoring formulas / REST | Java/C++ searchers & ONNX models |

**When not to use Burnish**:
- If your primary workload is log/metrics analytics and you want Kibana/Grafana/Beats compatibility out of the box, **Elasticsearch / OpenSearch / Quickwit** are far more mature choices.
- If you want an in-process single-shard library with no server or Raft overhead, embed **[Wimble](https://github.com/tiger3p/wimble)** directly.

---

## Consistency & durability model

- **Multi-Raft consensus**: Every node runs a `Meta-Raft` group (cluster topology, collections, schemas, IAM ledger) and per-shard `Shard-Raft` groups multiplexed over one segmented `SharedWal`.
- **HLC snapshot reads**: Queries select `"nrt"` (low-latency closed-timestamp read), `"fresh"` (barrier at current leader HLC), or `{"at_least": ...}` (read-your-writes token) — keeping lexical stats, vectors, relations, aggregations, and cursor pages on one exact timestamp.
- **Single-SSOT storage & fast restart**: Canonical bodies live once in `BodyStore` (`BRBODY02`, optional XChaCha20-Poly1305 at-rest encryption); Wimble indexes strip duplicate `.store` payloads. `BRIMAGE7` checkpoints enable fast warm restart, and WAL replay recovers unclean crashes.
- **Online elasticity & isolation**: Supports online shard split/merge, 4:1 geometric LSM dense-vector compaction (avoiding $O(N^2)$ HNSW rebuild cascades during bulk loads), and deterministic per-document error rejection (HTTP `400`, never fencing healthy shards).

---

## Quick start

### 1. Single container (node + HTTP API + Admin Console)

```sh
docker build -t burnish:latest .
docker run --rm -p 8080:8080 \
  -e BURNISH_ADMIN_PASSWORD='ChangeMe!2026' \
  burnish:latest
```

Open **`http://127.0.0.1:8080/`** in your browser and sign in with `admin` / `ChangeMe!2026`.

*(To omit the optional bundled `bmo-ko` Korean tokenizer model weights for a smaller image: `docker build --build-arg WITH_BMO_KO=false -t burnish:latest .`)*

### 2. 3-node HA Multi-Raft cluster

```sh
BURNISH_ADMIN_PASSWORD='ChangeMe!2026' docker compose up -d --build
```

### 3. Create a collection, write, atomic `PATCH inc`, and search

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

# Atomic numeric increment (uses COW ValueImage — zero text re-tokenization)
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

---

## Clients, plugins & deployment

| Category | Included in this repository |
| --- | --- |
| **Client SDKs & bindings** | Native TLS Zig SDK (`src/client.zig`), C ABI (`libburnish_client`, [`include/burnish_client.h`](include/burnish_client.h)), [Python](bindings/python/), [TypeScript](bindings/typescript/) |
| **Gateways & AI tooling** | Standalone REST/JSON gateway (`burnish-http`), embedded React/TS Admin Console (`ui/`), MCP server ([`tools/mcp/`](tools/mcp/)) |
| **Plugin ABIs** | In-engine C ABI v1 query/reranker plugins ([`include/burnish_plugin.h`](include/burnish_plugin.h)), C ABI v1 external tokenizer plugins ([`include/wimble_tokenizer_plugin.h`](include/wimble_tokenizer_plugin.h)), optional Korean `bmo-ko` plugin ([`plugins/bmo-ko/`](plugins/bmo-ko/)) |
| **Deployment** | [`Dockerfile`](Dockerfile), 3-node [`docker-compose.yml`](docker-compose.yml), Kubernetes Helm chart ([`deploy/helm/burnish/`](deploy/helm/burnish/)), systemd units ([`deploy/systemd/`](deploy/systemd/)) |

---

## Limitations (`v0.1.0`)

- **Pre-1.0 formats & APIs**: On-disk formats (`BRWAL`, `BRBODY`, `BRIMAGE`, `BRCSR`), wire frames, and HTTP/DSL specs may still change before `v1.0.0`.
- **Large-scale field validation**: Single-node, loopback multi-node, deterministic Raft simulation (`test-raft-dst`), and Wikipedia/relational/vector benchmarks are tested continuously, but large physical LAN clusters and 100M+ disk-bound workloads still need more real-world mileage.
- **Build requirements**: Targets **Zig `0.17.1`** ([`mise.toml`](mise.toml)) and **OpenSSL 3**.

---

## Building & testing from source

```sh
zig build                                    # Build burnish, burnish-http, libburnish_client
zig build test-product-unit --summary all    # Unit & architectural invariant tests
zig build test-client --summary all          # Native SDK, HTTP gateway, and C ABI tests
zig build test-product-e2e --summary all     # Live multi-node, HTTP, and C plugin E2E suites
zig build test-raft-dst -Dseeds=100 -Dhost-seeds=32
```

---

## Documentation

- [`ARCHITECTURE.md`](ARCHITECTURE.md) — system layers, Multi-Raft/HLC, Wimble integration, and source map
- [`docs/QUICKSTART.md`](docs/QUICKSTART.md) · [`docs/RUN.md`](docs/RUN.md) — cluster setup, `burnish.yaml`, TLS, IAM, backups, encryption, metrics
- [`docs/design/query-dsl.md`](docs/design/query-dsl.md) — Query DSL v2 (lexical, vector, hybrid, relations, scoring, aggregations)
- [`docs/architecture/multiraft.md`](docs/architecture/multiraft.md) · [`docs/contracts/client.md`](docs/contracts/client.md)
- [`CHANGELOG.md`](CHANGELOG.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`SECURITY.md`](SECURITY.md)

---

## License

Dual-licensed along the client/server architectural boundary (enforced automatically by `src/product/architecture_guard_test.zig`):

- **MIT**: `src/runtime/`, `src/protocol/`, `src/net/`, `src/sdk/`, `src/client.zig`, `src/c_client/`, `include/`, `bindings/`, `plugins/bmo-ko/`, and the external [`tiger3p/wimble`](https://github.com/tiger3p/wimble) kernel.
- **PolyForm-Shield-1.0.0**: `src/product/`, `src/cli/`, `src/http_gateway/`, `ui/` (free for internal and SaaS backend use at any scale; commercial license required only to sell Burnish itself as a competing search/DBaaS product).

See [`LICENSING.md`](LICENSING.md), [`LICENSE`](LICENSE), and [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
