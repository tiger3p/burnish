#!/usr/bin/env node
/**
 * End-to-end test for `burnish-mcp` over a live `burnish` + `burnish-http` stack.
 *
 * Covers:
 *   - MCP handshake (`initialize`, `notifications/initialized`, `ping`, `tools/list`)
 *   - `cluster_status` (readyz + status + routes + cluster_metrics)
 *   - `upsert_entity`, `get_entity`, `patch_entity`, `delete_entity`
 *   - `search` with 3-hop live ACL (`chunk -> document -> group <- user`) +
 *     Hybrid RRF (`window`), `mode: "fresh"`, and `exact_count: false` (`total_relation: "gte"`)
 *   - Zero-reindex ACL grant & revoke via `patch_entity` immediately reflected in `search`
 */

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../..");
const BURNISH_BIN = process.env.BURNISH_BIN || path.join(REPO_ROOT, "zig-out/bin/burnish");
const BURNISH_HTTP_BIN = process.env.BURNISH_HTTP_BIN || path.join(REPO_ROOT, "zig-out/bin/burnish-http");
const MCP_SCRIPT = path.join(__dirname, "burnish-mcp.mjs");

function waitOutput(proc, needle, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    let out = "";
    const timer = setTimeout(() => reject(new Error(`Timeout waiting for "${needle}". Log:\n${out}`)), timeoutMs);
    const onData = (chunk) => {
      out += chunk.toString();
      if (out.includes(needle)) {
        clearTimeout(timer);
        resolve(out);
      }
    };
    proc.stdout.on("data", onData);
    proc.stderr.on("data", onData);
    proc.on("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`Exited (${code}) before "${needle}". Log:\n${out}`));
    });
  });
}

class McpClient {
  constructor(proc) {
    this.proc = proc;
    this.nextId = 1;
    this.pending = new Map();
    this.rl = readline.createInterface({ input: proc.stdout });
    this.rl.on("line", (line) => {
      const msg = JSON.parse(line);
      if (msg.id !== undefined && this.pending.has(msg.id)) {
        const { resolve } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        resolve(msg);
      }
    });
  }

  request(method, params) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`MCP request timeout: ${method}`));
      }, 15000);
      this.pending.set(id, {
        resolve: (msg) => {
          clearTimeout(timer);
          resolve(msg);
        },
      });
      this.proc.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    });
  }

  notify(method, params) {
    this.proc.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method, params })}\n`);
  }

  async callTool(name, args = {}) {
    const resp = await this.request("tools/call", { name, arguments: args });
    assert.equal(resp.error, undefined, `Unexpected JSON-RPC error for ${name}: ${JSON.stringify(resp.error)}`);
    const text = resp.result.content?.[0]?.text ?? "{}";
    return { isError: Boolean(resp.result.isError), data: JSON.parse(text) };
  }

  close() {
    this.rl.close();
    this.proc.stdin.end();
  }
}

async function main() {
  if (!fs.existsSync(BURNISH_BIN) || !fs.existsSync(BURNISH_HTTP_BIN)) {
    throw new Error(`Missing binaries. Run 'zig build' first (${BURNISH_BIN}, ${BURNISH_HTTP_BIN}).`);
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "burnish-mcp-e2e-"));
  const nativePort = 29442;
  const peerPort = 29443;
  const metricsPort = 29400;
  const httpPort = 29480;

  const baseCfg = fs.readFileSync(path.join(REPO_ROOT, "examples/rag-acl/node.json"), "utf8");
  const patchedCfg = baseCfg
    .replace('".work/rag-acl-node"', JSON.stringify(path.join(tmpDir, "data")))
    .replace('"port": 18943', `"port": ${peerPort}`)
    .replace('"port": 19100', `"port": ${metricsPort}`)
    .replace('"port": 18942', `"port": ${nativePort}`)
    .replace('"testdata/client-tls/localhost.pem"', JSON.stringify(path.join(REPO_ROOT, "testdata/client-tls/localhost.pem")))
    .replace('"testdata/client-tls/localhost-key.pem"', JSON.stringify(path.join(REPO_ROOT, "testdata/client-tls/localhost-key.pem")));
  const cfgPath = path.join(tmpDir, "node.json");
  fs.writeFileSync(cfgPath, patchedCfg);

  const server = spawn(BURNISH_BIN, ["serve", cfgPath], { cwd: REPO_ROOT, stdio: ["ignore", "pipe", "pipe"] });
  let gw = null;
  let mcpProc = null;

  try {
    await waitOutput(server, `ready node=1 native=127.0.0.1:${nativePort}`);
    gw = spawn(
      BURNISH_HTTP_BIN,
      [
        "--listen", `127.0.0.1:${httpPort}`,
        "--endpoint", `127.0.0.1:${nativePort}`,
        "--server-name", "localhost",
        "--trust", path.join(REPO_ROOT, "testdata/client-tls/localhost.pem"),
        "--credential", "local-example-token",
        "--cluster-metrics", `127.0.0.1:${metricsPort}`,
      ],
      { cwd: REPO_ROOT, stdio: ["ignore", "pipe", "pipe"] },
    );
    await waitOutput(gw, `ready http=127.0.0.1:${httpPort}`);

    mcpProc = spawn(process.execPath, [MCP_SCRIPT], {
      env: { ...process.env, BURNISH_HTTP_URL: `http://127.0.0.1:${httpPort}` },
      stdio: ["pipe", "pipe", "pipe"],
    });
    const mcp = new McpClient(mcpProc);

    // 1. Handshake & tool discovery
    const init = await mcp.request("initialize", {
      protocolVersion: "2025-03-26",
      capabilities: {},
      clientInfo: { name: "mcp-e2e", version: "1.0.0" },
    });
    assert.equal(init.result.protocolVersion, "2025-03-26");
    assert.equal(init.result.serverInfo.name, "burnish-mcp");
    mcp.notify("notifications/initialized", {});

    const ping = await mcp.request("ping", {});
    assert.deepEqual(ping.result, {});

    const list = await mcp.request("tools/list", {});
    const toolNames = list.result.tools.map((t) => t.name).sort();
    assert.deepEqual(toolNames, [
      "cluster_status",
      "delete_entity",
      "get_entity",
      "patch_entity",
      "search",
      "upsert_entity",
    ]);

    // 2. cluster_status
    const st = await mcp.callTool("cluster_status", { include_metrics: true });
    assert.equal(st.isError, false);
    assert.equal(st.data.ready, true);
    assert.equal(st.data.cluster_metrics.burnish_ready, 1);

    // 3. Seed User -> Group <- Document <- Chunk via upsert_entity
    for (const call of [
      { kind: "group", key: "engineering", fields: { name: "engineering" } },
      { kind: "group", key: "finance", fields: { name: "finance" } },
      {
        kind: "user",
        key: "alice",
        fields: { handle: "alice", name: "Alice Chen" },
        references: { member_of: [{ kind: "group", key: "engineering" }] },
      },
      {
        kind: "document",
        key: "eng-doc",
        fields: { title: "Storage Forecast", classification: "internal" },
        references: { allowed_groups: [{ kind: "group", key: "engineering" }] },
      },
      {
        kind: "document",
        key: "fin-doc",
        fields: { title: "Q4 Forecast", classification: "confidential" },
        references: { allowed_groups: [{ kind: "group", key: "finance" }] },
      },
      {
        kind: "chunk",
        key: "c-eng",
        fields: { text: "raft wal capacity forecast engineering", embedding: [0.9, 0.3, 0.0, 0.0] },
        references: { in_document: [{ kind: "document", key: "eng-doc" }] },
      },
      {
        kind: "chunk",
        key: "c-fin",
        fields: { text: "q4 board revenue forecast confidential", embedding: [0.98, 0.1, 0.0, 0.0] },
        references: { in_document: [{ kind: "document", key: "fin-doc" }] },
      },
    ]) {
      const up = await mcp.callTool("upsert_entity", call);
      assert.equal(up.isError, false, `upsert failed: ${JSON.stringify(up.data)}`);
    }

    // 4. get_entity verification (omitting mode must default to "fresh" for read-your-writes)
    const gotAlice = await mcp.callTool("get_entity", { kind: "user", key: "alice" });
    assert.equal(gotAlice.isError, false);
    assert.equal(gotAlice.data.found, true);
    const projAlice = await mcp.callTool("get_entity", {
      kind: "user",
      key: "alice",
      source: { includes: ["handle"], include_references: false },
    });
    assert.equal(projAlice.isError, false);
    assert.equal(projAlice.data.source.fields.handle, "alice");
    assert.equal(projAlice.data.source.references, undefined);

    // 4b. Security & validation regressions: reject dot-segment traversal & invalid source type
    const traversal = await mcp.callTool("get_entity", { kind: "..", key: "status" });
    assert.equal(traversal.isError, true);
    assert.equal(traversal.data.ready, undefined, "path traversal must not escape /v1/entities/");
    const badSource = await mcp.callTool("get_entity", { kind: "user", key: "alice", source: "false" });
    assert.equal(badSource.isError, true);
    // Notification initialize without id must not emit a response
    mcp.notify("initialize", { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "notif", version: "1" } });
    const pingAfterNotif = await mcp.request("ping", {});
    assert.deepEqual(pingAfterNotif.result, {});

    // 5. Hybrid RAG + 3-hop ACL search in Burnish Query DSL (Alice only has engineering)
    const aclHybrid = {
      kinds: ["chunk"],
      filter: {
        relation: {
          field: "in_document",
          direction: "outgoing",
          targets: ["document"],
          where: {
            relation: {
              field: "allowed_groups",
              direction: "outgoing",
              targets: ["group"],
              where: {
                relation: {
                  field: "member_of",
                  direction: "incoming",
                  targets: ["user"],
                  where: { term: { field: "handle", value: "alice" } },
                },
              },
            },
          },
        },
      },
      retrieve: {
        branches: [
          { lexical: { match: { field: "text", text: "forecast" } }, size: 10 },
          { vector: { field: "embedding", nearest: { dense: [0.95, 0.2, 0.0, 0.0] } }, size: 10 },
        ],
        fuse: { rrf: 60.0 },
        size: 10,
      },
      include: {
        doc: { field: "in_document", targets: ["document"], limit: 1, source: ["title"] },
      },
      mode: "fresh",
      limit: 10,
    };
    const r1 = await mcp.callTool("search", aclHybrid);
    assert.equal(r1.isError, false, `aclHybrid failed: ${JSON.stringify(r1.data)}`);
    assert.deepEqual(r1.data.hits.map((h) => h.key), ["c-eng"]);
    assert.equal(r1.data.included?.document?.["eng-doc"]?.source?.fields?.title, "Storage Forecast");

    // 6. Grant & revoke finance via ONE patch_entity (0 chunk re-index!) -> immediate fresh visibility
    const patchGrant = await mcp.callTool("patch_entity", {
      kind: "user",
      key: "alice",
      reference_edits: [
        { field: "member_of", target: { kind: "group", key: "finance" }, present: true },
      ],
    });
    assert.equal(patchGrant.isError, false, `patchGrant failed: ${JSON.stringify(patchGrant.data)}`);

    const r2 = await mcp.callTool("search", aclHybrid);
    assert.equal(r2.isError, false);
    assert.deepEqual(r2.data.hits.map((h) => h.key).sort(), ["c-eng", "c-fin"]);

    const patchRevoke = await mcp.callTool("patch_entity", {
      kind: "user",
      key: "alice",
      reference_edits: [
        { field: "member_of", target: { kind: "group", key: "finance" }, present: false },
      ],
    });
    assert.equal(patchRevoke.isError, false, `patchRevoke failed: ${JSON.stringify(patchRevoke.data)}`);

    const r3 = await mcp.callTool("search", aclHybrid);
    assert.equal(r3.isError, false);
    assert.deepEqual(r3.data.hits.map((h) => h.key), ["c-eng"]);

    // 7. Also verify exact_count=false WAND path through MCP search
    const wand = await mcp.callTool("search", {
      kinds: ["chunk"],
      query: { term: { field: "text", value: "forecast" } },
      exact_count: false,
      mode: "fresh",
      limit: 5,
    });
    assert.equal(wand.isError, false);
    assert.equal(wand.data.total_relation, "gte");
    assert.equal(wand.data.hits.length, 2);

    // 8. Delete entity & confirm 404 on get_entity
    const del = await mcp.callTool("delete_entity", { kind: "chunk", key: "c-fin" });
    assert.equal(del.isError, false);
    const missing = await mcp.callTool("get_entity", { kind: "chunk", key: "c-fin", mode: "fresh" });
    assert.equal(missing.isError, false);
    assert.equal(missing.data.found, false);

    mcp.close();
    console.log("PASS: burnish-mcp E2E verified (CRUD, cluster_status, 3-hop ACL Hybrid RAG, exact_count=false).");
  } finally {
    if (mcpProc) mcpProc.kill("SIGTERM");
    if (gw) gw.kill("SIGTERM");
    server.kill("SIGTERM");
    await new Promise((r) => setTimeout(r, 300));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
