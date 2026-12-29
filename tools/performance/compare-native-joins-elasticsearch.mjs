// One server-side native parent/child query per request over a frozen forest.
import fs from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { createHash } from "node:crypto";
import { rows, Oracle } from "./oracle.mjs";
import { quantiles } from "./outcomes.mjs";
import { nativeQuery, routing } from './native-join.mjs';
const exec = promisify(execFile);
const [scenarioFile, output, clientModule, ca, passwordFile, mode = "full", expectedNodesText = "1"] = process.argv.slice(2);
const expectedNodes = Number(expectedNodesText);
if (!Number.isSafeInteger(expectedNodes) || expectedNodes < 1) throw Error("Invalid expected node count");
if (!passwordFile) throw Error("scenario output client-module ca password-file");
if (!["full", "ingest-only"].includes(mode)) throw Error("Unknown comparison mode");
const scenario = JSON.parse(fs.readFileSync(scenarioFile));
const { Client } = await import(pathToFileURL(resolve(clientModule)).href);
fs.mkdirSync(output, { recursive: false });
const client = new Client({ node: "https://localhost:19200", auth: { username: "comparison", password: fs.readFileSync(passwordFile, "utf8") }, tls: { ca: fs.readFileSync(ca) }, maxRetries: 0, requestTimeout: 240000 });
const indices = ["zsnative-tree"];
const id = key => Buffer.from(key.$bytes ?? key).toString("hex");
const now = () => Number(process.hrtime.bigint()) / 1e6;
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const input = []; for await (const row of rows(scenario.load_input)) input.push(row);
const samples = [], resources = [], phases = [];
let pit, timer, pendingSample = false, pids, resourceWork = Promise.resolve(), info;
const sampleResource = () => {
  pendingSample = true;
  resourceWork = resourceWork.then(async () => {
    const at = Date.now();
    try {
      const { stdout } = await exec("ps", ["-o", "pid=,rss=,%cpu=,time=", "-p", pids.join(",")]);
      resources.push({ at, server: stdout, client: process.memoryUsage() });
    } catch (err) {
      resources.push({ at, error: String(err), client: process.memoryUsage() });
    }
  }).finally(() => { pendingSample = false; });
  return resourceWork;
};
const stats = async () => {
  const r = await client.nodes.stats({ metric: ["process", "jvm", "fs", "indices", "transport"] });
  return { at: Date.now(), cpu_ms: Object.values(r.nodes).reduce((n, v) => n + v.process.cpu.total_in_millis, 0), client_cpu: process.cpuUsage(), raw: r };
};
async function phase(name, action) {
  const before = await stats(), begin = now();
  const result = await action();
  const elapsed_ms = now() - begin, after = await stats();
  phases.push({ name, elapsed_ms, before, after });
  fs.writeFileSync(`${output}/phases.json`, JSON.stringify(phases));
  return result;
}
async function search(search, metric) {
  const query = { ...nativeQuery(search), pit: { id: pit, keep_alive: '5m' } };
  metric.rpcs++;
  metric.request_json_bytes += Buffer.byteLength(JSON.stringify(query));
  const r = await client.search(query, { requestTimeout: 5000, signal: metric.signal });
  metric.response_json_bytes += Buffer.byteLength(JSON.stringify(r));
  if (r.timed_out || r._shards.failed) throw Error('Incomplete native join');
  return {count:r.hits.total.value,hits:r.hits.hits.map(h=>h._id)};
}
async function runRange(first, last, rate) {
  const start = now(), pending = new Set();
  for (let i = first; i < last; i++) {
    const due = start + (i - first) * 1000 / rate;
    while (now() < due) await sleep(Math.max(1, Math.ceil(due - now())));
    const row = input[i], s = { ordinal: i, family: row.family, due_ms: due - start, started_ms: now() - start,
      completed_ms: null, failure: null, rpcs: 0, request_json_bytes: 0, response_json_bytes: 0,
      returned_intermediate_documents: 0, transferred_reference_values: 0, frontiers: [] };
    samples.push(s);
    if (pending.size >= 64) { s.failure = "ClientCapacity"; s.completed_ms = now() - start; continue; }
    const controller = new AbortController();
    Object.defineProperty(s, "signal", { value: controller.signal });
    const deadline = setTimeout(() => controller.abort(), 5000);
    const p = search(row.search, s).then(result => { s.result = result; })
      .catch(error => { s.failure = String(error); }).finally(() => { clearTimeout(deadline); s.completed_ms = now() - start; pending.delete(p); });
    pending.add(p);
  }
  await Promise.all(pending);
}
try {
  const properties = { uid: { type: 'keyword' }, kind: { type:'keyword' },
    relation: {type:'join',relations:Object.fromEntries(Array.from({length:10},(_,i)=>['D'+i,'D'+(i+1)]))},
    title: { type: "text", analyzer: "whitespace" }, body: { type: "text", analyzer: "whitespace" },
    ...Object.fromEntries(["price", "stock", "status", "category", "updated_at"].map(n => [n, { type: "long" }])) };
  for (const name of indices) await client.indices.create({ index: name, settings: { number_of_shards: 11, number_of_replicas: 0, refresh_interval: "50ms", "index.translog.durability": "request" }, mappings: { dynamic: "strict", properties } });
  const health = await client.cluster.health({ index: indices, wait_for_status: "green", timeout: "10s" });
  if (health.timed_out || health.status !== "green") throw Error("Shards not ready");
  info = await client.info();
  const nodes = Object.values((await client.nodes.info({ metric: ["process"] })).nodes);
  if (nodes.length !== expectedNodes) throw Error(`Expected ${expectedNodes} processes, got ${nodes.length}`);
  pids = nodes.map(n => n.process.id);
  if (new Set(pids).size !== expectedNodes) throw Error("Distinct local PIDs required");
  fs.writeFileSync(`${output}/placement.json`, JSON.stringify({ nodes, shards: await client.cat.shards({ index: indices, format: "json" }) }, null, 2));
  await sampleResource();
  timer = setInterval(() => { if (!pendingSample) sampleResource().catch(() => {}); }, 1000);
  let edges = 0, documents = 0; const hash = createHash("sha256");
  async function* seed() {
    for await (const row of rows(scenario.seed_input)) {
      hash.update(JSON.stringify(row) + "\n");
      const m=row.mutation, level=Number(m.key.kind.slice(1)), n=Number(Buffer.from(m.key.key.$bytes??m.key.key).readBigUInt64BE());
      const parent=m.body.references.parent?.[0]; if(parent) edges++;
      documents++; yield {...m.body.fields,uid:id(m.key.key),kind:m.key.kind,
        relation:parent?{name:m.key.kind,parent:parent.kind+':'+id(parent.key)}:{name:m.key.kind},__routing:routing(level,n)};
    }
  }
  await phase("ingest", async () => {
    const begin = now();
    const result = await client.helpers.bulk({ datasource: seed(), concurrency: 8, flushBytes: 1048576, retries: 0,
      onDocument(doc) { const routing=doc.__routing; delete doc.__routing; return {index:{_index:indices[0],_id:doc.kind+':'+doc.uid,routing}}; },
      onDrop(drop) { throw Error(JSON.stringify(drop)); },
    });
    const durable_ms = now() - begin;
    if (result.failed || result.successful !== scenario.entities || edges !== scenario.edges) throw Error("Incomplete graph input");
    await client.indices.refresh({ index: indices });
    const visible = await client.count({ index: indices });
    if (visible.count !== documents) throw Error("Incomplete document publication");
    const fresh_ms = now() - begin;
    const stored = await client.count({index:indices,query:{bool:{must_not:[{term:{kind:'D0'}}]}}});
    const stored_edges=stored.count;
    if(stored_edges!==edges) throw Error('Published child count mismatch');
    fs.writeFileSync(`${output}/ingest.json`, JSON.stringify({ durable_ms, fresh_ms, documents, edges, stored_edges, result, canonical_sha256: hash.digest("hex") }));
  });
  if (mode === "ingest-only") {
    clearInterval(timer); await sampleResource();
    fs.writeFileSync(`${output}/summary.json`, JSON.stringify({ info, scenario, mode, phases }, null, 2));
  } else {
  pit = (await client.openPointInTime({ index: indices, keep_alive: "5m", allow_partial_search_results: false })).id;
  await phase('static_queries',()=>runRange(0,input.length,10));
  await client.closePointInTime({id:pit}); pit=null;
  clearInterval(timer); await sampleResource();
  fs.writeFileSync(`${output}/samples.json`, JSON.stringify(samples));
  // Independent full-data oracle is outside all performance/resource windows.
  const oracle = new Oracle(); let version = 0, checked = 0;
  for await (const row of rows(scenario.seed_input)) oracle.apply(row.mutation, ++version);
  for (const s of samples) {
    if (s.failure) continue;
    const row = input[s.ordinal];
    if (row.mutation) { oracle.apply(row.mutation, ++version); continue; }
    if (s.ordinal >= Object.keys(scenario.families).length) continue;
    const expected = oracle.search(row.search);
    if (expected.count !== s.result.count || JSON.stringify(expected.hits.map(h => h.id)) !== JSON.stringify(s.result.hits)) throw Error(`Oracle mismatch at ${s.ordinal}`);
    checked++;
  }
  const families = {};
  for (const family of new Set(samples.map(s => s.family))) {
    const all = samples.filter(s => s.family === family), ok = all.filter(s => !s.failure);
    families[family] = { planned: all.length, successful: ok.length, call: quantiles(ok.map(s => (s.completed_ms - s.started_ms) * 1e6)), submission_lag: quantiles(ok.map(s => (s.started_ms - s.due_ms) * 1e6)), scheduled: quantiles(ok.map(s => (s.completed_ms - s.due_ms) * 1e6)), rpcs: ok.reduce((n,s)=>n+s.rpcs,0), response_json_bytes: ok.reduce((n,s)=>n+s.response_json_bytes,0) };
  }
  fs.writeFileSync(`${output}/summary.json`, JSON.stringify({ info, scenario, families, checked, errors: samples.filter(s => s.failure), phases }, null, 2));
  if (samples.some(s => s.failure)) process.exitCode = 1;
  }
} catch (error) {
  fs.writeFileSync(`${output}/failure.json`, JSON.stringify({ error: String(error), stack: error.stack }));
  process.exitCode = 1;
} finally {
  clearInterval(timer);
  try {
    await resourceWork;
    fs.writeFileSync(`${output}/resources.json`, JSON.stringify(resources));
    fs.writeFileSync(`${output}/samples.json`, JSON.stringify(samples));
  } finally {
    if (pit) await client.closePointInTime({ id: pit }).catch(() => {});
    await client.close();
  }
}
