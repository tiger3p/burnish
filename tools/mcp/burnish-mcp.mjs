#!/usr/bin/env node
/**
 * Thin zero-dependency MCP (Model Context Protocol) server over `burnish-http`.
 *
 * Keeps `src/` (Burnish engine & gateway binaries) completely free of MCP or
 * external runtime dependencies. Speaks JSON-RPC 2.0 over stdio (newline-delimited
 * JSON per MCP stdio transport spec); diagnostic logs go strictly to stderr.
 *
 * Environment variables:
 *   BURNISH_HTTP_URL        Base URL of burnish-http (default: http://127.0.0.1:8080)
 *   BURNISH_HTTP_TOKEN      Optional Bearer token for authenticated gateways
 *   BURNISH_HTTP_TIMEOUT_MS Request timeout in milliseconds (default: 15000)
 */

import readline from "node:readline";

const SERVER_INFO = {
  name: "burnish-mcp",
  version: "0.2.0",
};

const SUPPORTED_PROTOCOL_VERSIONS = ["2025-03-26", "2024-11-05"];

const BASE_URL = (process.env.BURNISH_HTTP_URL || "http://127.0.0.1:8080").replace(/\/+$/, "");
const AUTH_TOKEN = process.env.BURNISH_HTTP_TOKEN || "";
const TIMEOUT_MS = (() => {
  const parsed = Number.parseInt(process.env.BURNISH_HTTP_TIMEOUT_MS || "15000", 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : 15000;
})();

const TOOLS = [
  {
    name: "search",
    description:
      "Execute a Burnish Query DSL search (Pipeline: let, query, filter, retrieve [vector/lexical/hybrid RRF+DBSF/rerank], score, sort, collapse, min_score, aggs, suggest, source, select, include, highlight, explain, offset, limit, page). Defaults to mode='fresh' for immediate read-your-writes consistency.",
    inputSchema: {
      type: "object",
      properties: {
        kinds: {
          type: "array",
          items: { type: "string" },
          description: "Target entity kinds (omit to search all permitted kinds).",
        },
        let: {
          type: "object",
          description: "Optional named Expression bindings reusable across filter, score, sort, select, and aggs.",
        },
        query: {
          description:
            "Burnish Query DSL Predicate (e.g. 'match_all', {\"match\":{\"field\":\"body\",\"text\":\"burnish\"}}, {\"and\":[..., {\"relation\":{...}}]}, {\"or\":[...]}).",
        },
        filter: {
          description:
            "Optional non-scoring Predicate (supports term, terms, range, geo_*, json_nested, cmp, and composable relation predicates).",
        },
        similarity: {
          type: "object",
          description: "Optional lexical BM25 / similarity provider override.",
        },
        retrieve: {
          type: "object",
          description:
            "Optional retrieval pipeline: single {\"vector\":{...}} or multi-branch {\"fuse\":{\"rrf\":60}|\"dbsf\",\"branches\":[...],\"size\":N,\"rerank\":[...]}.",
        },
        score: {
          description: "Optional terminal Expression computing final hit score (may reference {\"var\":\"score\"}).",
        },
        sort: {
          type: "array",
          description: "Optional array of sort specs: [{\"by\": <Expr>, \"order\": \"asc\"|\"desc\", \"missing\": \"first\"|\"last\"}].",
        },
        collapse: {
          type: "object",
          description: "Optional grouping/dedup spec: {\"by\": <Expr>, \"inner_hits\": N}.",
        },
        min_score: {
          type: "number",
          description: "Optional minimum final score threshold.",
        },
        aggs: {
          type: "object",
          description: "Optional named aggregates map: {\"name\": {\"sum\"|\"avg\"|\"min\"|\"max\"|\"count\"|\"terms\"|\"histogram\"|\"date_histogram\"|\"cardinality\": {...}}}.",
        },
        suggest: {
          type: "object",
          description: "Optional named completion/fuzzy suggest map.",
        },
        mode: {
          description: "Snapshot visibility mode: 'fresh' (default), 'nrt', or {'at_least':{...}}.",
          default: "fresh",
        },
        offset: {
          type: "integer",
          minimum: 0,
          description: "Optional shallow pagination offset (mutually exclusive with page).",
        },
        limit: {
          type: "integer",
          minimum: 0,
          default: 10,
          description: "Maximum hits to return (default 10).",
        },
        exact_count: {
          type: "boolean",
          default: true,
          description:
            "Set false to enable Block-Max WAND early termination for fast Top-K lexical queries (returns total_relation='gte').",
        },
        source: {
          description: "Optional source projection (boolean, string[], or {includes, excludes, include_references}).",
        },
        select: {
          type: "object",
          description: "Optional named computed value projections returned as hit.values.<name>.",
        },
        include: {
          type: "object",
          description: "Optional same-HLC 1-RTT relational hydration map returning normalized top-level included[kind][key] and per-hit links.",
        },
        highlight: {
          description: "Optional snippet highlighting specification (boolean or object).",
        },
        explain: {
          type: "boolean",
          description: "Optional BM25/fusion explanation tree per hit.",
        },
        page: {
          type: "object",
          description: "Optional snapshot-isolated cursor pagination options ({lifetime_ms}).",
        },
      },
    },
  },
  {
    name: "get_entity",
    description: "Fetch a single entity by kind and key from Burnish (GET /v1/entities/{kind}/{key}).",
    inputSchema: {
      type: "object",
      properties: {
        kind: { type: "string", minLength: 1, description: "Entity kind name." },
        key: { type: "string", minLength: 1, description: "Entity key." },
        mode: {
          type: "string",
          enum: ["fresh", "nrt"],
          default: "fresh",
          description: "Read visibility mode ('fresh' or 'nrt').",
        },
        source: {
          default: true,
          description:
            "Optional source projection: boolean, non-empty string[] of included field names, or {includes?, excludes?, include_references?}.",
        },
      },
      required: ["kind", "key"],
    },
  },
  {
    name: "upsert_entity",
    description:
      "Create or replace an entity atomically with optional outgoing references and optimistic concurrency conditions (PUT /v1/entities/{kind}/{key}).",
    inputSchema: {
      type: "object",
      properties: {
        kind: { type: "string", minLength: 1 },
        key: { type: "string", minLength: 1 },
        fields: { type: "object", description: "Field name -> value map." },
        references: {
          type: "object",
          description: "Reference field name -> array of {kind, key} targets.",
        },
        ttl_ms: { type: "integer", minimum: 1, description: "Optional document TTL in milliseconds." },
        idempotency_key: { type: "string", description: "Optional Idempotency-Key header for safe retries." },
        if_match: { type: "string", description: "Optional If-Match revision hex or '*'." },
        if_none_match: { type: "string", enum: ["*"], description: "Set '*' to require entity does not exist." },
      },
      required: ["kind", "key", "fields"],
    },
  },
  {
    name: "patch_entity",
    description:
      "Atomically patch selected fields or incremental reference edges on an existing entity (PATCH /v1/entities/{kind}/{key}). Ideal for zero-reindex ACL grant/revoke updates.",
    inputSchema: {
      type: "object",
      properties: {
        kind: { type: "string", minLength: 1 },
        key: { type: "string", minLength: 1 },
        fields: { type: "object", description: "Fields to update." },
        inc: {
          type: "object",
          description: "Atomic numeric increments (u64/i64/f64/f32 delta map applied server-side without read-modify-write).",
        },
        clear: { type: "array", items: { type: "string" }, description: "Field names to clear." },
        reference_edits: {
          type: "array",
          description: "Incremental reference edge edits: [{field, target: {kind, key}, present: true|false}].",
          items: {
            type: "object",
            properties: {
              field: { type: "string" },
              target: {
                type: "object",
                properties: { kind: { type: "string" }, key: { type: "string" } },
                required: ["kind", "key"],
              },
              present: { type: "boolean" },
            },
            required: ["field", "target", "present"],
          },
        },
        ttl_ms: { type: "integer", minimum: 1 },
        idempotency_key: { type: "string" },
        if_match: { type: "string" },
      },
      required: ["kind", "key"],
    },
  },
  {
    name: "delete_entity",
    description: "Atomically delete an entity by kind and key (DELETE /v1/entities/{kind}/{key}).",
    inputSchema: {
      type: "object",
      properties: {
        kind: { type: "string", minLength: 1 },
        key: { type: "string", minLength: 1 },
        idempotency_key: { type: "string" },
        if_match: { type: "string" },
      },
      required: ["kind", "key"],
    },
  },
  {
    name: "cluster_status",
    description:
      "Inspect Burnish gateway readiness, shard routes, and optional cluster Raft/live-doc/heap metrics.",
    inputSchema: {
      type: "object",
      properties: {
        include_metrics: {
          type: "boolean",
          default: true,
          description: "Include summary metrics from /v1/cluster/metrics when enabled on the gateway.",
        },
      },
    },
  },
];

function requireEntitySegment(val, name) {
  if (typeof val !== "string" || val.trim().length === 0) {
    throw new Error(`'${name}' must be a non-empty string`);
  }
  if (val === "." || val === ".." || val.includes("\0")) {
    throw new Error(`'${name}' must not be '.', '..', or contain NUL`);
  }
  return val;
}

async function httpRequest(method, urlPath, { body, headers = {}, expectText = false } = {}) {
  const reqHeaders = { ...headers };
  if (AUTH_TOKEN) {
    reqHeaders.Authorization = `Bearer ${AUTH_TOKEN}`;
  }
  const init = {
    method,
    headers: reqHeaders,
    signal: AbortSignal.timeout(TIMEOUT_MS),
  };
  if (body !== undefined) {
    reqHeaders["Content-Type"] = "application/json";
    init.body = JSON.stringify(body);
  }
  const resp = await fetch(`${BASE_URL}${urlPath}`, init);
  const raw = await resp.text();
  if (expectText) {
    return { status: resp.status, ok: resp.ok, text: raw };
  }
  let data = null;
  try {
    data = raw.length > 0 ? JSON.parse(raw) : {};
  } catch {
    data = { raw };
  }
  return { status: resp.status, ok: resp.ok, data };
}

function buildMutationHeaders(args) {
  const headers = {};
  if (typeof args.idempotency_key === "string" && args.idempotency_key.length > 0) {
    headers["Idempotency-Key"] = args.idempotency_key;
  }
  if (typeof args.if_match === "string" && args.if_match.length > 0) {
    headers["If-Match"] = args.if_match;
  }
  if (typeof args.if_none_match === "string" && args.if_none_match.length > 0) {
    headers["If-None-Match"] = args.if_none_match;
  }
  return headers;
}

function summarizeClusterMetrics(promText) {
  const pick = [
    "burnish_ready",
    "burnish_total_live_docs",
    "burnish_meta_leader_id",
    "burnish_topology_epoch",
    "burnish_shared_wal_fsyncs_total",
    "burnish_fenced_shards",
    "burnish_process_max_rss_bytes",
  ];
  const out = {};
  for (const line of promText.split("\n")) {
    if (!line || line.startsWith("#")) continue;
    const sp = line.indexOf(" ");
    if (sp < 0) continue;
    const key = line.slice(0, sp);
    if (pick.includes(key)) {
      const num = Number(line.slice(sp + 1).trim());
      out[key] = Number.isFinite(num) ? num : line.slice(sp + 1).trim();
    }
  }
  return out;
}

async function handleToolCall(name, args) {
  const input = args && typeof args === "object" ? args : {};

  switch (name) {
    case "search": {
      const payload = {
        mode: input.mode ?? "fresh",
        limit: input.limit ?? 10,
      };
      for (const k of [
        "kinds",
        "let",
        "query",
        "filter",
        "similarity",
        "retrieve",
        "score",
        "sort",
        "collapse",
        "min_score",
        "aggs",
        "suggest",
        "exact_count",
        "source",
        "select",
        "include",
        "highlight",
        "explain",
        "offset",
        "page",
      ]) {
        if (input[k] !== undefined) payload[k] = input[k];
      }
      const res = await httpRequest("POST", "/v1/search", { body: payload });
      return { ok: res.ok, status: res.status, result: res.data };
    }

    case "get_entity": {
      const kind = requireEntitySegment(input.kind, "kind");
      const key = requireEntitySegment(input.key, "key");
      const mode = input.mode ?? "fresh";
      if (mode !== "fresh" && mode !== "nrt") {
        throw new Error("'mode' must be 'fresh' or 'nrt'");
      }
      const queryParts = [`mode=${encodeURIComponent(mode)}`];
      if (input.source !== undefined) {
        if (typeof input.source === "boolean") {
          queryParts.push(`source=${input.source ? "true" : "false"}`);
        } else if (Array.isArray(input.source)) {
          if (input.source.length === 0 || !input.source.every((s) => typeof s === "string" && s.length > 0)) {
            throw new Error("'source' array must contain non-empty field name strings");
          }
          queryParts.push(`source_includes=${input.source.map((s) => encodeURIComponent(s)).join(",")}`);
        } else if (input.source && typeof input.source === "object") {
          const allowed = new Set(["includes", "excludes", "include_references"]);
          for (const k of Object.keys(input.source)) {
            if (!allowed.has(k)) throw new Error(`unknown 'source' key '${k}'`);
          }
          if (input.source.includes !== undefined) {
            if (!Array.isArray(input.source.includes) || input.source.includes.length === 0 || !input.source.includes.every((s) => typeof s === "string" && s.length > 0)) {
              throw new Error("'source.includes' must be a non-empty array of field names");
            }
            queryParts.push(`source_includes=${input.source.includes.map((s) => encodeURIComponent(s)).join(",")}`);
          }
          if (input.source.excludes !== undefined) {
            if (!Array.isArray(input.source.excludes) || input.source.excludes.length === 0 || !input.source.excludes.every((s) => typeof s === "string" && s.length > 0)) {
              throw new Error("'source.excludes' must be a non-empty array of field names");
            }
            queryParts.push(`source_excludes=${input.source.excludes.map((s) => encodeURIComponent(s)).join(",")}`);
          }
          if (input.source.include_references !== undefined) {
            if (typeof input.source.include_references !== "boolean") {
              throw new Error("'source.include_references' must be a boolean");
            }
            queryParts.push(`include_references=${input.source.include_references ? "true" : "false"}`);
          }
        } else {
          throw new Error("'source' must be a boolean, non-empty string[], or {includes?, excludes?, include_references?}");
        }
      }
      const urlPath = `/v1/entities/${encodeURIComponent(kind)}/${encodeURIComponent(key)}?${queryParts.join("&")}`;
      const res = await httpRequest("GET", urlPath);
      const isNotFoundEntity = res.status === 404 && res.data && res.data.found === false;
      return { ok: res.ok || isNotFoundEntity, status: res.status, result: res.data };
    }

    case "upsert_entity": {
      const kind = requireEntitySegment(input.kind, "kind");
      const key = requireEntitySegment(input.key, "key");
      if (!input.fields || typeof input.fields !== "object" || Array.isArray(input.fields)) {
        throw new Error("'fields' must be a JSON object");
      }
      const body = { fields: input.fields };
      if (input.references !== undefined) body.references = input.references;
      if (input.ttl_ms !== undefined) body.ttl_ms = input.ttl_ms;
      const res = await httpRequest(
        "PUT",
        `/v1/entities/${encodeURIComponent(kind)}/${encodeURIComponent(key)}`,
        { body, headers: buildMutationHeaders(input) },
      );
      return { ok: res.ok, status: res.status, result: res.data };
    }

    case "patch_entity": {
      const kind = requireEntitySegment(input.kind, "kind");
      const key = requireEntitySegment(input.key, "key");
      const body = {};
      for (const k of ["fields", "inc", "clear", "reference_edits", "ttl_ms"]) {
        if (input[k] !== undefined) body[k] = input[k];
      }
      if (Object.keys(body).length === 0) {
        throw new Error("patch_entity requires at least one of fields, inc, clear, reference_edits, or ttl_ms");
      }
      const res = await httpRequest(
        "PATCH",
        `/v1/entities/${encodeURIComponent(kind)}/${encodeURIComponent(key)}`,
        { body, headers: buildMutationHeaders(input) },
      );
      return { ok: res.ok, status: res.status, result: res.data };
    }

    case "delete_entity": {
      const kind = requireEntitySegment(input.kind, "kind");
      const key = requireEntitySegment(input.key, "key");
      const res = await httpRequest(
        "DELETE",
        `/v1/entities/${encodeURIComponent(kind)}/${encodeURIComponent(key)}`,
        { headers: buildMutationHeaders(input) },
      );
      return { ok: res.ok, status: res.status, result: res.data };
    }

    case "cluster_status": {
      const includeMetrics = input.include_metrics !== false;
      const [readyz, status, routes, metrics] = await Promise.all([
        httpRequest("GET", "/readyz"),
        httpRequest("GET", "/v1/status"),
        httpRequest("GET", "/v1/routes"),
        includeMetrics
          ? httpRequest("GET", "/v1/cluster/metrics", { expectText: true }).catch(() => null)
          : Promise.resolve(null),
      ]);
      const summary = {
        gateway_url: BASE_URL,
        ready: readyz.ok,
        readyz: readyz.data,
        status: status.data,
        routes: routes.ok ? routes.data : { error: routes.data, status: routes.status },
      };
      if (metrics && metrics.ok) {
        summary.cluster_metrics = summarizeClusterMetrics(metrics.text);
      }
      return { ok: status.ok, status: status.status, result: summary };
    }

    default:
      return null;
  }
}

function send(msg) {
  process.stdout.write(`${JSON.stringify(msg)}\n`);
}

function sendResult(id, result) {
  send({ jsonrpc: "2.0", id, result });
}

function sendError(id, code, message, data) {
  const err = { code, message };
  if (data !== undefined) err.data = data;
  send({ jsonrpc: "2.0", id, error: err });
}

async function handleMessage(msg) {
  if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
    if (msg && msg.id !== undefined) {
      sendError(msg.id, -32600, "Invalid JSON-RPC 2.0 request");
    }
    return;
  }

  const isNotification = msg.id === undefined;

  switch (msg.method) {
    case "initialize": {
      if (isNotification) return;
      const requested = msg.params?.protocolVersion;
      const protocolVersion = SUPPORTED_PROTOCOL_VERSIONS.includes(requested)
        ? requested
        : SUPPORTED_PROTOCOL_VERSIONS[0];
      sendResult(msg.id, {
        protocolVersion,
        capabilities: {
          tools: { listChanged: false },
        },
        serverInfo: SERVER_INFO,
      });
      return;
    }

    case "notifications/initialized":
    case "notifications/cancelled":
      return;

    case "ping":
      if (!isNotification) sendResult(msg.id, {});
      return;

    case "tools/list":
      if (!isNotification) sendResult(msg.id, { tools: TOOLS });
      return;

    case "tools/call": {
      if (isNotification) return;
      const toolName = msg.params?.name;
      const toolArgs = msg.params?.arguments;
      if (typeof toolName !== "string") {
        sendError(msg.id, -32602, "tools/call requires string 'name'");
        return;
      }
      try {
        const outcome = await handleToolCall(toolName, toolArgs);
        if (outcome === null) {
          sendError(msg.id, -32602, `Unknown tool: ${toolName}`);
          return;
        }
        sendResult(msg.id, {
          content: [
            {
              type: "text",
              text: JSON.stringify(outcome.result, null, 2),
            },
          ],
          isError: !outcome.ok,
        });
      } catch (err) {
        sendResult(msg.id, {
          content: [
            {
              type: "text",
              text: JSON.stringify({ error: err instanceof Error ? err.message : String(err) }),
            },
          ],
          isError: true,
        });
      }
      return;
    }

    default:
      if (!isNotification) {
        sendError(msg.id, -32601, `Method not found: ${msg.method}`);
      }
  }
}

const rl = readline.createInterface({
  input: process.stdin,
  crlfDelay: Infinity,
});

// Serialize requests in arrival order to keep stdio responses deterministic and clean.
let chain = Promise.resolve();
rl.on("line", (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  chain = chain
    .then(async () => {
      let parsed;
      try {
        parsed = JSON.parse(trimmed);
      } catch (err) {
        sendError(null, -32700, `Parse error: ${err instanceof Error ? err.message : String(err)}`);
        return;
      }
      await handleMessage(parsed);
    })
    .catch((err) => {
      process.stderr.write(`[burnish-mcp] internal error: ${err instanceof Error ? err.stack || err.message : String(err)}\n`);
    });
});

rl.on("close", () => {
  chain.finally(() => {
    process.exitCode = 0;
  });
});
