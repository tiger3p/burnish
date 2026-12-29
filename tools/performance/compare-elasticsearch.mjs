import fs from "node:fs";
import { createReadStream } from "node:fs";
import { createInterface } from "node:readline";
import { createHash } from "node:crypto";
import { pathToFileURL } from "node:url";
import { resolve } from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
const exec = promisify(execFile);
const [seed, output, clientModule, ca, passwordFile] = process.argv.slice(2);
const mode = "fields-only";
if (!seed || !output || !clientModule || !ca || !passwordFile)
  throw Error("seed output client-module ca password-file");
const { Client } = await import(pathToFileURL(resolve(clientModule)).href);
fs.mkdirSync(output, { recursive: false });
const client = new Client({
  node: "https://localhost:19200",
  auth: {
    username: "comparison",
    password: fs.readFileSync(passwordFile, "utf8"),
  },
  tls: { ca: fs.readFileSync(ca) },
  maxRetries: 0,
  requestTimeout: 240000,
});
const indices = ["zscompare-a", "zscompare-b", "zscompare-c"];
const properties = {
  title: { type: "text", analyzer: "whitespace" },
  body: { type: "text", analyzer: "whitespace" },
  ...Object.fromEntries(
    ["price", "stock", "status", "category", "updated_at"].map((n) => [
      n,
      { type: "long" },
    ]),
  ),
};
let count = 0,
  edges = 0,
  rawBytes = 0;
const hash = createHash("sha256");
const clock = () => Number(process.hrtime.bigint()) / 1e6;
async function* documents() {
  const input = createInterface({
    input: createReadStream(seed),
    crlfDelay: Infinity,
  });
  for await (const line of input) {
    if (!line) continue;
    hash.update(line + "\n");
    rawBytes += Buffer.byteLength(line) + 1;
    const r = JSON.parse(line).mutation;
    const doc = {
      ...r.body.fields,
      __index: "zscompare-" + r.key.kind.toLowerCase(),
      __id: Buffer.from(r.key.key).toString("hex"),
    };
    if (Object.values(r.body.references ?? {}).some((x) => x.length !== 0))
      throw Error("Expected the shared fields-only input");
    count++;
    yield doc;
  }
}
let result;
let timer, sampling = Promise.resolve(), samplePending = false;
const resources = [];
const overlapRate = Number(process.env.COMPARISON_SEARCH_RATE ?? 0);
const overlapActive = Number(process.env.COMPARISON_SEARCH_ACTIVE ?? 16);
if (!Number.isSafeInteger(overlapRate) || overlapRate < 0 || !Number.isSafeInteger(overlapActive) || overlapActive <= 0) throw Error("Invalid overlap search configuration");
let searchStop = false, searchLoop, searchOrigin, searchEnd, searchFailure;
const searchSamples = [], searches = new Set();
async function searchArrivals() {
  searchOrigin = clock();
  for (let ordinal = 0; !searchStop; ordinal++) {
    if (ordinal >= overlapRate * 240) throw Error("Search sample capacity exceeded");
    const due = searchOrigin + ordinal * 1000 / overlapRate;
    // Timer callbacks may arrive early; arrivals must not precede their due time.
    while (!searchStop && clock() < due)
      await new Promise(resolve => setTimeout(resolve, Math.max(1, Math.ceil(due - clock()))));
    if (searchStop) break;
    const row = { due_ns: Math.round((due - searchOrigin) * 1e6), started_ns: Math.round((clock() - searchOrigin) * 1e6), completed_ns: 0, count: null, failure: null };
    searchSamples.push(row);
    if (searches.size >= overlapActive) {
      row.failure = "ClientCapacity";
      row.completed_ns = Math.round((clock() - searchOrigin) * 1e6);
      continue;
    }
    const call = client.search({ index: indices, search_type: "dfs_query_then_fetch", size: 10, track_total_hits: true, _source: false, request_cache: false, allow_partial_search_results: false, query: { term: { body: "w0000042" } } }, { requestTimeout: 5000 }).then(r => {
      row.count = r.hits.total.value;
      if (row.count > 2343 || r.hits.hits.length > 10 || r._shards.failed) row.failure = "InvalidSearchResult";
    }).catch(error => { row.failure = String(error); }).finally(() => {
      row.completed_ns = Math.round((clock() - searchOrigin) * 1e6);
      searches.delete(call);
    });
    searches.add(call);
  }
  await Promise.all(searches);
}
try {
  for (const index of indices)
    await client.indices.create({
      index,
      settings: {
        number_of_shards: 8,
        number_of_replicas: 0,
        refresh_interval: "50ms",
        "index.translog.durability": "request",
      },
      mappings: { dynamic: "strict", properties },
    });
  const health = await client.cluster.health({ index: indices, wait_for_status: "green", timeout: "10s" });
  if (health.timed_out || health.status !== "green") throw Error("Comparison shards not ready");
  const info = await client.info(),
    before = await client.nodes.stats({
      metric: ["process", "jvm", "fs", "indices"],
    });
  const nodeInfo = await client.nodes.info({ metric: ["process"] });
  const nodes = Object.values(nodeInfo.nodes);
  if (nodes.length !== 1) throw Error("Comparison requires one server process");
  const pid = nodes[0].process.id;
  const sample = () => {
    samplePending = true;
    sampling = sampling.then(async () => {
      const at = Date.now();
      try {
        const { stdout } = await exec("ps", ["-o", "pid=,rss=,%cpu=,time=", "-p", String(pid)]);
        resources.push({ at, ps: stdout });
      } catch (err) {
        resources.push({ at, error: String(err) });
      }
    }).finally(() => { samplePending = false; });
    return sampling;
  };
  await sample();
  timer = setInterval(() => {
    if (!samplePending) sample().catch(() => {});
  }, 1000);
  const cpuBefore = process.cpuUsage(),
    start = clock();
  const startWall = Date.now();
  if (overlapRate) searchLoop = searchArrivals().catch(error => { searchFailure = error; searchStop = true; });
  result = await client.helpers.bulk({
    datasource: documents(),
    concurrency: 8,
    flushBytes: 1024 * 1024,
    retries: 0,
    onDocument(doc) {
      const index = doc.__index,
        id = doc.__id;
      delete doc.__index;
      delete doc.__id;
      return { index: { _index: index, _id: id } };
    },
    onDrop(drop) {
      throw Error(JSON.stringify(drop));
    },
  });
  const durable = clock();
  if (result.failed || result.successful !== 100000 || count !== 100000)
    throw Error("Incomplete input " + JSON.stringify(result));
  await client.indices.refresh({ index: indices });
  const visibleCount = await client.count({ index: indices });
  const visible = clock();
  const visibleWall = Date.now();
  searchEnd = searchOrigin === undefined ? null : Math.round((clock() - searchOrigin) * 1e6);
  searchStop = true;
  clearInterval(timer);
  await sample();
  if (visibleCount.count !== 100000) throw Error("Search count mismatch");
  const after = await client.nodes.stats({
    metric: ["process", "jvm", "fs", "indices"],
  });
  if (searchLoop) await searchLoop;
  if (searchFailure) throw searchFailure;
  const counts = [];
  for (const term of [
    "w0000000",
    "w0000001",
    "w0000042",
    "w0001000",
    "w0004095",
  ]) {
    const r = await client.search({
      index: indices,
      search_type: "dfs_query_then_fetch",
      size: 10,
      track_total_hits: true,
      query: { term: { body: term } },
    });
    counts.push({
      term,
      total: r.hits.total,
      hits: r.hits.hits.map((x) => ({
        index: x._index,
        id: x._id,
        score: x._score,
      })),
    });
  }
  const summary = {
    mode,
    server: info,
    source: { seed, sha256: hash.digest("hex"), count, edges, rawBytes },
    contract: {
      copies: 1,
      shards_per_kind: 8,
      kinds: 3,
      tls: true,
      translog: "request",
      refresh: "50ms",
      driver: "official @elastic/elasticsearch 9.5.0",
      concurrency: 8,
      flushBytes: 1024 * 1024,
      relationship_semantics: "none; shared text/value baseline",
    },
    durable_ms: durable - start,
    search_visible_ms: visible - start,
    search_count: visibleCount.count,
    bulk: result,
    driver_cpu: process.cpuUsage(cpuBefore),
    resource_window: { pid, start_ms: startWall, visible_ms: visibleWall, sample_period_ms: 1000,
      interpretation: "ps RSS samples, not exact peak; server CPU uses nodes stats before/after including observation overhead" },
    resources,
    overlap: overlapRate ? { rate: overlapRate, active: overlapActive, window_ns: searchEnd, samples: searchSamples } : null,
    before,
    after,
    counts,
  };
  fs.writeFileSync(output + "/summary.json", JSON.stringify(summary, null, 2));
  console.log(
    JSON.stringify({
      durable_ms: summary.durable_ms,
      search_visible_ms: summary.search_visible_ms,
      count,
      edges,
      bulk: result,
    }),
  );
} catch (error) {
  fs.writeFileSync(
    output + "/failure.json",
    JSON.stringify(
      { error: String(error), stack: error.stack, result, count, edges, overlap: overlapRate ? { samples: searchSamples, failure: String(searchFailure ?? error) } : null },
      null,
      2,
    ),
  );
  throw error;
} finally {
  searchStop = true;
  clearInterval(timer);
  try { await sampling; if (searchLoop) await searchLoop; } finally { await client.close(); }
}
