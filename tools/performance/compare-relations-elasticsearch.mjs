// ES application-side semijoins over the same logical references as Burnish.
// Not a measurement of ES parent/child joins or a global atomic ES snapshot.
import fs from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { createHash } from "node:crypto";
import { rows, Oracle } from "./oracle.mjs";
import { quantiles } from "./outcomes.mjs";
const exec = promisify(execFile);
const [scenarioFile, output, clientModule, ca, passwordFile, mode = "full"] = process.argv.slice(2);
if (!passwordFile) throw Error("scenario output client-module ca password-file");
if (!["full", "ingest-only"].includes(mode)) throw Error("Unknown comparison mode");
const scenario = JSON.parse(fs.readFileSync(scenarioFile));
const { Client } = await import(pathToFileURL(resolve(clientModule)).href);
fs.mkdirSync(output, { recursive: false });
const client = new Client({ node: "https://localhost:19200", auth: { username: "comparison", password: fs.readFileSync(passwordFile, "utf8") }, tls: { ca: fs.readFileSync(ca) }, maxRetries: 0, requestTimeout: 240000 });
const indices = ["A", "B", "C"].map(k => "zsrelations-" + k.toLowerCase());
const index = kind => "zsrelations-" + kind.toLowerCase();
const id = key => Buffer.from(key.$bytes ?? key).toString("hex");
const now = () => Number(process.hrtime.bigint()) / 1e6;
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const input = []; for await (const row of rows(scenario.load_input)) input.push(row);
const samples = [], resources = [], phases = [];
let pit, timer, pendingSample = false, pid, resourceWork = Promise.resolve(), info;
const sampleResource = () => {
  pendingSample = true;
  resourceWork = resourceWork.then(async () => {
    const at = Date.now();
    try {
      const { stdout } = await exec("ps", ["-o", "pid=,rss=,%cpu=,time=", "-p", String(pid)]);
      resources.push({ at, server: stdout, client: process.memoryUsage() });
    } catch (err) {
      resources.push({ at, error: String(err), client: process.memoryUsage() });
    }
  }).finally(() => { pendingSample = false; });
  return resourceWork;
};
const stats = async () => {
  const r = await client.nodes.stats({ metric: ["process", "jvm", "fs", "indices"] });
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
function valueFilters(plan) {
  const nodes = [];
  for (const p of plan?.predicates ?? []) {
    if (p.compare) {
      const c = p.compare, name = plan.fields[c.left.field].name;
      nodes.push(c.op === "eq" ? { term: { [name]: c.right.signed } } : { range: { [name]: { [c.op]: c.right.signed } } });
    } else if (p.conjunction) nodes.push({ bool: { filter: [nodes[p.conjunction.left], nodes[p.conjunction.right]] } });
    else throw Error("Unimplemented fixture predicate");
  }
  return nodes.length ? [nodes.at(-1)] : [];
}
async function request(query, metric) {
  metric.rpcs++;
  metric.request_json_bytes += Buffer.byteLength(JSON.stringify(query));
  const r = await client.search(query, { requestTimeout: 5000, signal: metric.signal });
  metric.response_json_bytes += Buffer.byteLength(JSON.stringify(r));
  if (r.timed_out || r._shards.failed) throw Error("Incomplete search");
  if (r.pit_id) pit = r.pit_id;
  return r;
}
async function fetchAll(kind, filters, metric) {
  const result = new Map(); let after;
  do {
    const r = await request({ pit: { id: pit, keep_alive: "5m" }, size: 1024, track_total_hits: false,
      query: { bool: { filter: [{ term: { _index: index(kind) } }, ...filters] } },
      _source: ["uid", "to_a", "to_b"], sort: ["_shard_doc"], ...(after ? { search_after: after } : {}),
    }, metric);
    for (const hit of r.hits.hits) result.set(hit._source.uid, hit._source);
    after = r.hits.hits.length === 1024 ? r.hits.hits.at(-1).sort : null;
  } while (after);
  metric.returned_intermediate_documents += result.size;
  return result;
}
async function termsFetch(kind, field, keys, filters, metric) {
  const values = [...keys], result = new Map();
  // Below ES's 65,536 terms default. Chunking changes transport, not results.
  for (let i = 0; i < values.length; i += 50000) {
    const batch = await fetchAll(kind, [...filters, { terms: { [field]: values.slice(i, i + 50000) } }], metric);
    for (const [key, doc] of batch) result.set(key, doc);
  }
  return result;
}
async function search(search, metric) {
  const stages = search.relations.stages;
  let eligible = await fetchAll(stages.at(-1).target_kind, valueFilters(stages.at(-1).values), metric);
  for (let i = stages.length - 1; i >= 0; i--) {
    const stage = stages[i], sourceKind = i ? stages[i - 1].target_kind : search.kinds[0];
    const filters = i ? valueFilters(stages[i - 1].values) : valueFilters(search.analytics);
    if (stage.direction === "incoming") {
      const keys = new Set();
      for (const doc of eligible.values()) for (const key of doc[stage.field] ?? []) { keys.add(key); metric.transferred_reference_values++; }
      eligible = await termsFetch(sourceKind, "uid", keys, filters, metric);
    } else eligible = await termsFetch(sourceKind, stage.field, eligible.keys(), filters, metric);
    metric.frontiers.push({ stage: i, eligible: eligible.size });
    if (!eligible.size) break;
  }
  // Fetch the result fields and apply the same exact count / top-10 ordering.
  if (!eligible.size) return { count: 0, hits: [] };
  const keys = [...eligible.keys()];
  if (keys.length > 10000) throw Error("Fixture root population exceeded");
  const r = await request({ pit: { id: pit, keep_alive: "5m" }, size: search.limit, track_total_hits: true, _source: false,
    query: { bool: { filter: [{ term: { _index: index(search.kinds[0]) } }, { terms: { uid: keys } }] } },
    sort: [{ price: "asc" }, { uid: "asc" }],
  }, metric);
  return { count: r.hits.total.value, hits: r.hits.hits.map(hit => `${search.kinds[0]}:${hit._id}`) };
}
async function patch(mutation, signal) {
  const edits = (mutation.body.reference_edits ?? []).map(e => ({ field: e.field, target: id(e.target.key), present: e.present }));
  const r = await client.update({ index: index(mutation.key.kind), id: id(mutation.key.key), retry_on_conflict: 0,
    script: { lang: "painless", source: "for (def e : params.edits) { if (e.present) { if (!ctx._source[e.field].contains(e.target)) { ctx._source[e.field].add(e.target); } } else { ctx._source[e.field].removeIf(x -> x == e.target); } } for (def e : params.fields.entrySet()) { ctx._source[e.getKey()] = e.getValue(); }",
      params: { edits, fields: mutation.body.fields ?? {} } },
  }, { requestTimeout: 5000, signal });
  if (r.result !== "updated") throw Error("Expected a real update");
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
    const p = (row.search ? search(row.search, s).then(result => { s.result = result; }) : patch(row.mutation, controller.signal))
      .catch(error => { s.failure = String(error); }).finally(() => { clearTimeout(deadline); s.completed_ms = now() - start; pending.delete(p); });
    pending.add(p);
  }
  await Promise.all(pending);
}
try {
  const properties = { uid: { type: "keyword" }, to_a: { type: "keyword" }, to_b: { type: "keyword" },
    title: { type: "text", analyzer: "whitespace" }, body: { type: "text", analyzer: "whitespace" },
    ...Object.fromEntries(["price", "stock", "status", "category", "updated_at"].map(n => [n, { type: "long" }])) };
  for (const name of indices) await client.indices.create({ index: name, settings: { number_of_shards: 8, number_of_replicas: 0, refresh_interval: "50ms", "index.translog.durability": "request" }, mappings: { dynamic: "strict", properties } });
  const health = await client.cluster.health({ index: indices, wait_for_status: "green", timeout: "10s" });
  if (health.timed_out || health.status !== "green") throw Error("Shards not ready");
  info = await client.info();
  const nodes = Object.values((await client.nodes.info({ metric: ["process"] })).nodes);
  if (nodes.length !== 1) throw Error("Single process required");
  pid = nodes[0].process.id;
  await sampleResource();
  timer = setInterval(() => { if (!pendingSample) sampleResource().catch(() => {}); }, 1000);
  let edges = 0, documents = 0; const hash = createHash("sha256");
  async function* seed() {
    for await (const row of rows(scenario.seed_input)) {
      hash.update(JSON.stringify(row) + "\n");
      const m = row.mutation, refs = {};
      for (const [name, targets] of Object.entries(m.body.references)) { edges += targets.length; refs[name] = targets.map(t => id(t.key)); }
      documents++; yield { ...m.body.fields, ...refs, uid: id(m.key.key), __kind: m.key.kind };
    }
  }
  await phase("ingest", async () => {
    const begin = now();
    const result = await client.helpers.bulk({ datasource: seed(), concurrency: 8, flushBytes: 1048576, retries: 0,
      onDocument(doc) { const kind = doc.__kind; delete doc.__kind; return { index: { _index: index(kind), _id: doc.uid } }; },
      onDrop(drop) { throw Error(JSON.stringify(drop)); },
    });
    const durable_ms = now() - begin;
    if (result.failed || result.successful !== scenario.entities || edges !== scenario.edges) throw Error("Incomplete graph input");
    await client.indices.refresh({ index: indices });
    const visible = await client.count({ index: indices });
    if (visible.count !== documents) throw Error("Incomplete document publication");
    const fresh_ms = now() - begin;
    const stored = await client.search({ index: indices, size: 0, aggs: { a: { value_count: { field: "to_a" } }, b: { value_count: { field: "to_b" } } } });
    const stored_edges = stored.aggregations.a.value + stored.aggregations.b.value;
    if (stored_edges !== edges || stored._shards.failed) throw Error("Published reference count mismatch");
    fs.writeFileSync(`${output}/ingest.json`, JSON.stringify({ durable_ms, fresh_ms, documents, edges, stored_edges, result, canonical_sha256: hash.digest("hex") }));
  });
  if (mode === "ingest-only") {
    clearInterval(timer); await sampleResource();
    fs.writeFileSync(`${output}/summary.json`, JSON.stringify({ info, scenario, mode, phases }, null, 2));
  } else {
  pit = (await client.openPointInTime({ index: indices, keep_alive: "5m", allow_partial_search_results: false })).id;
  await phase("static_queries", () => runRange(0, 400, 10));
  await client.closePointInTime({ id: pit }); pit = null;
  await phase("updates", () => runRange(400, 600, 10));
  await phase("update_publication", () => client.indices.refresh({ index: indices }));
  pit = (await client.openPointInTime({ index: indices, keep_alive: "5m", allow_partial_search_results: false })).id;
  await phase("post_update_queries", () => runRange(600, input.length, 10));
  await client.closePointInTime({ id: pit }); pit = null;
  clearInterval(timer); await sampleResource();
  fs.writeFileSync(`${output}/samples.json`, JSON.stringify(samples));
  // Independent full-data oracle is outside all performance/resource windows.
  const oracle = new Oracle(); let version = 0, checked = 0;
  const staticSeenByFamily = new Map(), checkedByFamily = {};
  for await (const row of rows(scenario.seed_input)) oracle.apply(row.mutation, ++version);
  for (const s of samples) {
    if (s.failure) continue;
    const row = input[s.ordinal];
    if (row.mutation) { oracle.apply(row.mutation, ++version); continue; }
    if (s.ordinal < 600) {
      const seen = staticSeenByFamily.get(s.family) ?? 0;
      staticSeenByFamily.set(s.family, seen + 1);
      if (seen % 5 !== 0) continue;
    }
    const expected = oracle.search(row.search);
    if (expected.count !== s.result.count || JSON.stringify(expected.hits.map(h => h.id)) !== JSON.stringify(s.result.hits)) throw Error(`Oracle mismatch at ${s.ordinal} (${s.family})`);
    checkedByFamily[s.family] = (checkedByFamily[s.family] ?? 0) + 1;
    checked++;
  }
  for (const [family, seen] of staticSeenByFamily) {
    if (seen > 0 && !checkedByFamily[family]) throw Error(`Oracle missed static family ${family}`);
  }
  const families = {};
  for (const family of new Set(samples.filter(s => s.ordinal < 400).map(s => s.family))) {
    const all = samples.filter(s => s.ordinal < 400 && s.family === family), ok = all.filter(s => !s.failure);
    families[family] = { planned: all.length, successful: ok.length, scheduled: quantiles(ok.map(s => (s.completed_ms - s.due_ms) * 1e6)), rpcs: ok.reduce((n,s)=>n+s.rpcs,0), response_json_bytes: ok.reduce((n,s)=>n+s.response_json_bytes,0) };
  }
  fs.writeFileSync(`${output}/summary.json`, JSON.stringify({ info, scenario, families, checked, checkedByFamily, errors: samples.filter(s => s.failure), phases }, null, 2));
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
