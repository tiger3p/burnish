# `burnish-mcp` — MCP Server for Burnish

Thin, zero-dependency Model Context Protocol (MCP) stdio server over `burnish-http`. Keeps the Burnish engine and gateway binaries completely free of MCP or Node.js runtime dependencies.

## Prerequisites

- Running `burnish` + `burnish-http` (e.g. `./scripts/dev-up.sh --profile rag-acl --seed`)
- Node.js 22+ (no `npm install` required)

## Exposed Tools

| Tool | HTTP Endpoint | Purpose |
|---|---|---|
| `search` | `POST /v1/search` | Burnish Query DSL: BM25, dense/sparse vector, hybrid RRF/DBSF `retrieve`, composable `relation` joins (live ACL) & `include` hydration, `exact_count: false` WAND, highlighting, named `aggs`/`select` (defaults to `mode: "fresh"`) |
| `get_entity` | `GET /v1/entities/{kind}/{key}` | Point lookup with stored fields, field projection (`source`), and references |
| `upsert_entity` | `PUT /v1/entities/{kind}/{key}` | Atomic create/replace with references, TTL, and OCC (`If-Match` / `If-None-Match`) |
| `patch_entity` | `PATCH /v1/entities/{kind}/{key}` | Partial field/reference mutation and atomic numeric `inc` (ideal for zero-reindex ACL updates) |
| `delete_entity` | `DELETE /v1/entities/{kind}/{key}` | Atomic delete with optional OCC |
| `cluster_status` | `GET /readyz`, `/v1/status`, `/v1/routes`, `/v1/cluster/metrics` | Gateway readiness, shard routes, and live Raft/WAL/RSS summary |

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `BURNISH_HTTP_URL` | `http://127.0.0.1:8080` | Base URL of `burnish-http` |
| `BURNISH_HTTP_TOKEN` | _(empty)_ | Optional Bearer token when gateway `auth_tokens` is enabled |
| `BURNISH_HTTP_TIMEOUT_MS` | `15000` | Per-request HTTP timeout in milliseconds |

## Claude Desktop / Cursor / Claude Code Configuration

Using `npx` (published on npm as `burnish-mcp`):

```json
{
  "mcpServers": {
    "burnish": {
      "command": "npx",
      "args": ["-y", "burnish-mcp"],
      "env": {
        "BURNISH_HTTP_URL": "http://127.0.0.1:8080"
      }
    }
  }
}
```

Or if installed via Homebrew / `install.sh` (which installs `burnish-mcp` on `PATH`), set `"command": "burnish-mcp"` with `"args": []`, or point directly to a source checkout:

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

## Verify End-to-End

```sh
node tools/mcp/test_e2e.mjs
```
