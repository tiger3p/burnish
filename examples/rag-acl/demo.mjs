#!/usr/bin/env node
/**
 * Live Multi-Hop ACL (Zero Re-index) + Hybrid RAG Demo for Burnish.
 *
 * Graph model:
 *   user --member_of--> group <--allowed_groups-- document <--in_document-- chunk
 *
 * Demonstrates:
 *   1. Seeding users, groups, documents, and text+vector chunks via /v1/bulk.
 *   2. Running Hybrid RAG (BM25 + Dense Vector RRF) filtered by a 3-hop ACL join
 *      for user "alice" (initially in "engineering" only -> sees eng chunks only).
 *   3. Granting "finance" to user/alice via ONE PATCH /v1/entities/user/alice
 *      (0 chunk re-indexing!) -> next mode="fresh" search immediately reveals
 *      finance chunks.
 *   4. Revoking "finance" via ONE PATCH -> finance chunks disappear immediately.
 *
 * Usage:
 *   node examples/rag-acl/demo.mjs [--seed-only] [--url http://127.0.0.1:8080]
 */

import fs from "node:fs";
import { fileURLToPath } from "node:url";

const args = process.argv.slice(2);
const seedOnly = args.includes("--seed-only");
const urlIdx = args.indexOf("--url");
const BASE_URL = (
  (urlIdx >= 0 && args[urlIdx + 1]) ||
  process.env.BURNISH_HTTP_URL ||
  "http://127.0.0.1:8080"
).replace(/\/+$/, "");

async function req(method, urlPath, body) {
  const headers = {};
  if (process.env.BURNISH_HTTP_TOKEN) {
    headers.Authorization = `Bearer ${process.env.BURNISH_HTTP_TOKEN}`;
  }
  const init = { method, headers };
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(body);
  }
  const resp = await fetch(`${BASE_URL}${urlPath}`, init);
  const text = await resp.text();
  if (!resp.ok) {
    throw new Error(`${method} ${urlPath} failed (HTTP ${resp.status}): ${text}`);
  }
  return text ? JSON.parse(text) : {};
}

export function buildAclHybridQuery(userHandle, lexicalTerm, queryVector) {
  return {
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
                where: { term: { field: "handle", value: userHandle } },
              },
            },
          },
        },
      },
    },
    retrieve: {
      branches: [
        { lexical: { match: { field: "text", text: lexicalTerm } }, size: 20 },
        { vector: { field: "embedding", nearest: { dense: queryVector } }, size: 20 },
      ],
      fuse: { rrf: 60.0 },
      size: 20,
    },
    include: {
      doc: { field: "in_document", targets: ["document"], limit: 1, source: ["title", "classification"] },
    },
    source: true,
    mode: "fresh",
    limit: 10,
  };
}

export async function seedRagAclDataset() {
  const bulk = {
    kinds: ["group", "user", "document", "chunk"],
    items: [
      { op: "put", kind: "group", key: "engineering", fields: { name: "engineering" } },
      { op: "put", kind: "group", key: "finance", fields: { name: "finance" } },
      {
        op: "put",
        kind: "user",
        key: "alice",
        fields: { handle: "alice", name: "Alice Chen" },
        references: { member_of: [{ kind: "group", key: "engineering" }] },
      },
      {
        op: "put",
        kind: "user",
        key: "bob",
        fields: { handle: "bob", name: "Bob Patel" },
        references: { member_of: [{ kind: "group", key: "finance" }] },
      },
      {
        op: "put",
        kind: "document",
        key: "eng-arch",
        fields: { title: "Multi-Raft Storage Forecast Architecture", classification: "internal" },
        references: { allowed_groups: [{ kind: "group", key: "engineering" }] },
      },
      {
        op: "put",
        kind: "document",
        key: "q4-board",
        fields: { title: "Q4 Confidential Revenue Forecast", classification: "confidential" },
        references: { allowed_groups: [{ kind: "group", key: "finance" }] },
      },
      {
        op: "put",
        kind: "chunk",
        key: "chk-eng-1",
        fields: {
          text: "SharedWAL capacity forecast and Raft checkpoint tuning guide for engineering",
          embedding: [0.92, 0.35, 0.05, 0.0],
        },
        references: { in_document: [{ kind: "document", key: "eng-arch" }] },
      },
      {
        op: "put",
        kind: "chunk",
        key: "chk-fin-1",
        fields: {
          text: "Q4 board revenue forecast and enterprise ARR projection confidential",
          embedding: [0.98, 0.15, 0.02, 0.0],
        },
        references: { in_document: [{ kind: "document", key: "q4-board" }] },
      },
    ],
  };
  return req("POST", "/v1/bulk", bulk);
}

async function main() {
  console.log(`[rag-acl] Seeding graph (user -> group <- document <- chunk) at ${BASE_URL}...`);
  await seedRagAclDataset();
  if (seedOnly) {
    console.log("[rag-acl] Seed complete. Open Playground or run demo.mjs without --seed-only.");
    return;
  }

  const query = buildAclHybridQuery("alice", "forecast", [0.96, 0.25, 0.03, 0.0]);

  const t0 = performance.now();
  const before = await req("POST", "/v1/search", query);
  const beforeMs = (performance.now() - t0).toFixed(2);
  const beforeKeys = before.hits.map((h) => h.key);
  console.log(`[1] Alice (engineering only) Hybrid RAG + 3-hop ACL (${beforeMs} ms):`, beforeKeys);
  if (JSON.stringify(beforeKeys) !== JSON.stringify(["chk-eng-1"])) {
    throw new Error(`Expected ['chk-eng-1'] before grant, got ${JSON.stringify(beforeKeys)}`);
  }

  console.log("[2] Granting finance group to user/alice via ONE PATCH (0 chunk re-index)...");
  const tGrant = performance.now();
  await req("PATCH", "/v1/entities/user/alice", {
    reference_edits: [
      { field: "member_of", target: { kind: "group", key: "finance" }, present: true },
    ],
  });
  const afterGrant = await req("POST", "/v1/search", query);
  const grantMs = (performance.now() - tGrant).toFixed(2);
  const grantKeys = afterGrant.hits.map((h) => h.key);
  console.log(`[3] Alice (engineering + finance) immediately sees (${grantMs} ms total patch+search):`, grantKeys);
  if (!grantKeys.includes("chk-eng-1") || !grantKeys.includes("chk-fin-1") || grantKeys.length !== 2) {
    throw new Error(`Expected both chunks after grant, got ${JSON.stringify(grantKeys)}`);
  }

  console.log("[4] Revoking finance group from user/alice via ONE PATCH (0 chunk re-index)...");
  const tRevoke = performance.now();
  await req("PATCH", "/v1/entities/user/alice", {
    reference_edits: [
      { field: "member_of", target: { kind: "group", key: "finance" }, present: false },
    ],
  });
  const afterRevoke = await req("POST", "/v1/search", query);
  const revokeMs = (performance.now() - tRevoke).toFixed(2);
  const revokeKeys = afterRevoke.hits.map((h) => h.key);
  console.log(`[5] Alice after instant revoke (${revokeMs} ms total patch+search):`, revokeKeys);
  if (JSON.stringify(revokeKeys) !== JSON.stringify(["chk-eng-1"])) {
    throw new Error(`Expected ['chk-eng-1'] after revoke, got ${JSON.stringify(revokeKeys)}`);
  }

  console.log("\nSUCCESS: Live 3-hop ACL grant & revoke reflected in Hybrid RAG with 0 chunk re-indexing.");
}

const isEntrypoint =
  process.argv[1] &&
  fs.realpathSync(fileURLToPath(import.meta.url)) === fs.realpathSync(process.argv[1]);

if (isEntrypoint) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
