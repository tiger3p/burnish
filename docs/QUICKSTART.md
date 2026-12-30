# Burnish 30-Second Quickstart

External developer guide to launch Burnish in one command, run the live 3-hop ACL + Hybrid RAG demo (zero chunk re-indexing), attach AI agents via `burnish-mcp`, explore the built-in Admin Console / Playground UI, call HTTP/JSON and Python SDKs, and reproduce the Elasticsearch comparison benchmark.

> Internal architecture and protocol specifications live separately in [ARCHITECTURE.md](../ARCHITECTURE.md) and [docs/product/requirements.md](product/requirements.md).

## 0. One-Touch Deployment (Docker · Compose · Bare-Metal 3-Node · Kubernetes)

All deployment modes share the exact same model: **infrastructure-only `burnish.yaml`** (zero hardcoded collections or 64-bit shard ranges), **Meta-Raft unified IAM**, and the **built-in Admin Console SPA** served directly by `burnish-http` (zero Node.js at runtime). Collections are created dynamically after boot via the Admin Console or `PUT /v1/collections/{kind}`.

### Option A: Single Container (`docker run`, Engine + HTTP API + Admin Console)

No config file or TLS setup required. Internal TLS certificates, `burnish.yaml`, and initial `admin` superadmin credentials are initialized automatically under `/var/lib/burnish`:

```sh
docker build -t burnish:latest .
docker run --rm -p 8080:8080 -e BURNISH_ADMIN_PASSWORD='ChangeMe!2026' burnish:latest
```

Open `http://127.0.0.1:8080/` in your browser, sign in as `admin`, and create your first collection in **Collections** (or via `PUT /v1/collections/article`).
If `BURNISH_ADMIN_PASSWORD` is omitted, Burnish prints a cryptographically random one-time password on first boot (`docker logs`).

Useful standalone options:
- Persist data across restarts: `-v burnish-data:/var/lib/burnish`
- Tune heap/disk budget: `-e BURNISH_MEMORY_LIMIT=2Gi -e BURNISH_DISK_LIMIT=10Gi`
- Disable IAM auth for local experimenting: `-e BURNISH_SECURITY_ENABLED=false`

### Option B: 3-Node HA Multi-Raft Cluster (`docker compose`)

Spins up 3 Multi-Raft nodes (`burnish-1..3` sharing a single [deploy/compose/burnish.yaml](../deploy/compose/burnish.yaml) with internal mTLS) plus the stateless `burnish-http` gateway and Admin Console:

```sh
BURNISH_ADMIN_PASSWORD='ChangeMe!2026' docker compose up -d --build
curl -s http://127.0.0.1:8080/readyz
```

Open `http://127.0.0.1:8080/`, sign in as `admin`, and create a replicated collection (`shards: 2, replicas: 3`) in **Collections** — shards are split across `[0, u64_max]` and voters balanced automatically across all 3 nodes.
(If host port `8080` is busy, run `BURNISH_HTTP_PORT=18080 BURNISH_ADMIN_PASSWORD='ChangeMe!2026' docker compose up -d`.)

### Option C: Physical 3-Server Cluster (Bare-Metal / Multi-VM)

Deploy the exact same `/etc/burnish/burnish.yaml` to all 3 hosts (`10.0.1.11`, `10.0.1.12`, `10.0.1.13`) — **only `BURNISH_NODE_ID` differs per host** (self is skipped automatically from `cluster.seeds`):

```yaml
cluster:
  name: prod-search
  seeds:
    - "1=10.0.1.11:9101"
    - "2=10.0.1.12:9101"
    - "3=10.0.1.13:9101"
node:
  id: 1 # Override per host via BURNISH_NODE_ID=1|2|3
  data_dir: /var/lib/burnish/data
network:
  native: "0.0.0.0:9000"
  peer: "0.0.0.0:9101"
  metrics: "0.0.0.0:9100"
resources:
  cpu_workers: 4
  memory_limit: 8Gi
  disk_limit: 100Gi
security:
  enabled: true
  tls:
    cert: /etc/burnish/tls/node.pem
    key: /etc/burnish/tls/node-key.pem
    ca: /etc/burnish/tls/ca.pem
  credentials:
    - client: burnish-http
      management: true
      token_sha256: "<64-hex-sha256-of-gateway-secret>"
      permissions: { read: true, write: true, admin: true }
```

Start each node (with shared cluster CA + per-host SAN cert covering its IP/DNS):

```sh
# Host 1 (10.0.1.11), Host 2 (10.0.1.12 -> NODE_ID=2), Host 3 (10.0.1.13 -> NODE_ID=3)
BURNISH_NODE_ID=1 BURNISH_ADMIN_PASSWORD='ChangeMe!2026' \
  burnish serve /etc/burnish/burnish.yaml

# Stateless HTTP Gateway + Admin Console (on any host or load-balanced pair)
burnish-http \
  --listen 0.0.0.0:8080 \
  --endpoints 10.0.1.11:9000,10.0.1.12:9000,10.0.1.13:9000 \
  --trust /etc/burnish/tls/ca.pem \
  --credential-file /etc/burnish/gateway.token \
  --expected-client burnish-http \
  --require-auth \
  --console-dir /usr/share/burnish/console
```

### Option D: Kubernetes (`deploy/helm/burnish`)

Zero `initContainers` and zero per-pod config templates: all StatefulSet pods mount one shared `burnish.yaml` with `node.id: auto` (`pod-0 -> 1`, `pod-1 -> 2`, `pod-2 -> 3`):

```sh
# 1. Create TLS Secret (`burnish-tls`), gateway secret (`burnish-gw`), and initial admin password Secret
GW_SECRET="$(openssl rand -hex 32)"
GW_SHA256="$(printf '%s' "$GW_SECRET" | openssl dgst -sha256 | awk '{print $NF}')"
kubectl create secret generic burnish-gw --from-literal=credential="$GW_SECRET"
kubectl create secret generic burnish-admin --from-literal=password='ChangeMe!2026'

# 2. Install 3-node StatefulSet + 2-replica HTTP Gateway & Admin Console
helm install burnish deploy/helm/burnish \
  --set security.adminPasswordSecret=burnish-admin \
  --set security.gatewayCredentialSecret=burnish-gw \
  --set security.gatewayTokenSha256="$GW_SHA256"

# 3. Port-forward Admin Console & API
kubectl port-forward svc/burnish-http 8080:8080
```

---

## 0-bis. Local Native Experience (Without Docker)

### Option E: Homebrew or One-Line Prebuilt Installer (`macOS arm64`, `Linux x86_64`, `Linux arm64`)

```sh
# Homebrew (macOS & Linux)
brew install tiger3p/tap/burnish
BURNISH_ADMIN_PASSWORD='ChangeMe!2026' burnish up

# Or zero-dependency shell installer (verifies SHA-256 fail-closed into ~/.local)
curl -fsSL https://raw.githubusercontent.com/tiger3p/burnish/main/scripts/install.sh | sh
BURNISH_ADMIN_PASSWORD='ChangeMe!2026' ~/.local/bin/burnish up
```

`burnish up [dir]` initializes `<dir>` (default `./burnish-data`) with private `0o600` ECDSA P-256 TLS certificates, `burnish.yaml`, and `<dir>/client.json` (ready for `burnish admin burnish-data/client.json status`, `burnish import`, and Python `Client.from_client_json("burnish-data")`), and serves the REST API + built-in Admin Console on `http://127.0.0.1:8080/`.

To package a local ReleaseFast archive (`darwin-arm64`, `linux-x86_64`, `linux-arm64`):

```sh
./scripts/package-release.sh
```

### Option F: From Source Checkout (One Command)

```sh
./scripts/dev-up.sh --profile rag-acl --seed
```

`dev-up.sh` builds binaries if needed, launches a single-node `burnish` server (`:18942`, Prometheus metrics `:19100`) and `burnish-http` (`http://127.0.0.1:8080/` with embedded Playground UI), seeds the `user -> group <- document <- chunk` graph, and stops both processes cleanly on `Ctrl+C`. (Use `--profile quickstart` for the `author`/`article` Playground scenario.)

### Run the Live 3-Hop ACL + Hybrid RAG Demo (Zero Chunk Re-index)

In a second terminal while `dev-up.sh --profile rag-acl` is running:

```sh
node examples/rag-acl/demo.mjs
```

This runs a Hybrid RAG query (BM25 + dense vector RRF) filtered by a live 3-hop ACL join (`chunk -> document -> group <- user`), then grants and revokes `group/finance` on `user/alice` via a single `PATCH /v1/entities/user/alice` (`reference_edits`) with **0 chunk re-indexing** and immediately verifies fresh visibility.

### Attach AI Agents via `burnish-mcp` (Zero npm Dependencies)

Add to Claude Desktop, Cursor, or Claude Code MCP config (details in [tools/mcp/README.md](../tools/mcp/README.md)):

```json
{
  "mcpServers": {
    "burnish": {
      "command": "node",
      "args": ["/ABS/PATH/TO/burnish/tools/mcp/burnish-mcp.mjs"],
      "env": {
        "BURNISH_HTTP_URL": "http://127.0.0.1:8080"
      }
    }
  }
}
```

Verify the MCP server end-to-end (`search`, `get_entity`, `upsert_entity`, `patch_entity`, `delete_entity`, `cluster_status`):

```sh
node tools/mcp/test_e2e.mjs
```

---

## Prerequisites (Building from Source)

- Zig toolchain (`mise exec -- zig version`, or repository toolchain)
- OpenSSL 3.x (`libssl` / `libcrypto` via pkg-config)
- Optional: Python 3.10+ (for `bindings/python/burnish_client/`), Node.js 22+ (for benchmark scripts using `JSON.rawJSON`)

## 1. Build Binaries and Native Client Library

```sh
zig build -Doptimize=ReleaseFast
```

This installs:
- `./zig-out/bin/burnish` — Multi-Raft cluster node server & native CLI
- `./zig-out/bin/burnish-http` — HTTP/JSON gateway with embedded Playground UI
- `./zig-out/lib/libburnish_client.{dylib,so}` & `./zig-out/include/burnish_client.h` — native C ABI client library

## 2. Start the Node and HTTP Gateway (with Playground + Live Cluster Metrics)

**Terminal 1** — launch a single-node server with `author` + `article` kinds and operational Prometheus metrics on `:19100`:

```sh
./zig-out/bin/burnish serve examples/quickstart/node.json
```

Wait for `ready node=1 native=127.0.0.1:18942 metrics=127.0.0.1:19100`.

**Terminal 2** — launch the HTTP/JSON gateway with embedded Playground UI on `:8080` and cluster metrics proxy enabled:

```sh
./zig-out/bin/burnish-http \
  --listen 127.0.0.1:8080 \
  --endpoint 127.0.0.1:18942 \
  --server-name localhost \
  --trust testdata/client-tls/localhost.pem \
  --credential local-example-token \
  --cluster-metrics 127.0.0.1:19100
```

Wait for `ready http=127.0.0.1:8080`.

## 3. Explore in the Embedded Playground UI

Open `http://127.0.0.1:8080/` (or `http://127.0.0.1:8080/playground`) in your browser:

1. Switch to **Seed & Mutate** and click **1. Seed Sample Authors & Articles** (`POST /v1/bulk`).
2. Click **3. Run Join Search** (`POST /v1/search`) — the join filters `article` documents whose outgoing `by_author` reference points to an `author` with `rating >= 99` (`0` hits initially because Ada's rating is `98`).
3. Return to **Seed & Mutate**, click **2. Update Parent Author (Ada rating 98 -> 100)** (`PATCH /v1/entities/author/ada`), then click **3. Run Join Search** again — both of Ada's articles immediately appear with latency in milliseconds.
4. Open **Shards, Raft & Budget** to inspect live Shard-Raft leaders, applied indices, live document counts, SharedWAL fsyncs, and Data/Control/Native memory budget usage.

## 4. Same Flow via `curl` or Python SDK

### `curl`

```sh
# Seed parent author and child article
curl -sS -X PUT http://127.0.0.1:8080/v1/entities/author/ada \
  -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: quickstart-author-ada' \
  -d '{"fields":{"name":"Ada Lovelace","rating":98}}'

curl -sS -X PUT http://127.0.0.1:8080/v1/entities/article/art-1 \
  -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: quickstart-art-1' \
  -d '{"fields":{"title":"burnish distributed search","views":500},"references":{"by_author":[{"kind":"author","key":"ada"}]}}'

# Mutate parent author (no child re-index required)
curl -sS -X PATCH http://127.0.0.1:8080/v1/entities/author/ada \
  -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: quickstart-author-ada-v2' \
  -d '{"fields":{"rating":100}}'

# Verify live distributed join search
curl -sS -X POST http://127.0.0.1:8080/v1/search \
  -H 'Content-Type: application/json' \
  -d '{
    "kinds": ["article"],
    "query": {"term": {"field": "title", "value": "burnish"}},
    "relations": {
      "stages": [{"field": "by_author", "direction": "outgoing", "target_kind": "author", "query": {"numeric_range": {"field": "rating", "type": "u64", "min": 99, "max": 1000}}}],
      "conditions": [{"exists": {"stage": 0}}],
      "root": 0
    },
    "mode": "fresh",
    "limit": 10
  }'

# Inspect shard / Raft / heap budget metrics
curl -sS http://127.0.0.1:8080/v1/cluster/metrics | head -n 30
```

### Python (`ctypes` over `libburnish_client`)

```python
import sys
sys.path.insert(0, "bindings/python")
from burnish_client import Client

with Client(
    host="127.0.0.1",
    port=18942,
    server_name="localhost",
    trust_pem_file="testdata/client-tls/localhost.pem",
    credential="local-example-token",
) as client:
    # Seed parent author and child article (standalone on a fresh node)
    client.put("author", "ada", {"fields": {"name": "Ada Lovelace", "rating": 98}})
    client.put(
        "article",
        "art-1",
        {
            "fields": {"title": "burnish distributed search", "views": 500},
            "references": {"by_author": [{"kind": "author", "key": "ada"}]},
        },
    )

    # Mutate parent author (no child re-index required)
    client.patch("author", "ada", {"fields": {"rating": 100}})

    # Verify live distributed join search
    res = client.search({
        "kinds": ["article"],
        "query": {"term": {"field": "title", "value": "burnish"}},
        "relations": {
            "stages": [{"field": "by_author", "direction": "outgoing", "target_kind": "author", "query": {"numeric_range": {"field": "rating", "type": "u64", "min": 99, "max": 1000}}}],
            "conditions": [{"exists": {"stage": 0}}],
            "root": 0,
        },
        "mode": "fresh",
        "limit": 10,
    })
    print(res["count"], res["hits"])
```

## 5. Benchmarks & Verified Evidence

Verified Elasticsearch 9.5.6 vs Burnish comparison numbers, methodology, and lessons live in:
- [docs/benchmarks.md](benchmarks.md) ([한국어](benchmarks.ko.md)) - Full-text, relational join, Multi-Raft, vector, and aggregation benchmark measurements and current limits
- [tools/performance/README.md](../tools/performance/README.md) - Benchmark harnesses and local reproduction scripts
- [tools/wiki/README.md](../tools/wiki/README.md) & [tools/performance/README.md](../tools/performance/README.md) — local Wikipedia fixture preparation and benchmark runners
