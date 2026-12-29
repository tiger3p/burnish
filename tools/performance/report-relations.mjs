// Equal logical-work denominators; post-update validation is not a static sample.
import fs from "node:fs";
import { rows } from "./oracle.mjs";
import { quantiles } from "./outcomes.mjs";
const [zigDirectory, esDirectory, output] = process.argv.slice(2);
if (!output) throw Error("zig-directory es-directory output-json");
const zig = []; for await (const row of rows(`${zigDirectory}/samples.jsonl`)) if (row.kind === "scenario") zig.push(row);
const es = JSON.parse(fs.readFileSync(`${esDirectory}/samples.json`));
const queryFamilies = [...new Set(zig.filter(s => s.ordinal < 400).map(s => s.family))];
const family = (all, system) => {
  const success = all.filter(s => system === "zig" ? s.success : !s.failure);
  const api = success.map(s => system === "zig" ? s.completed_ns - s.submitted_ns : (s.completed_ms - s.started_ms) * 1e6);
  const scheduled = success.map(s => system === "zig" ? s.completed_ns - s.due_ns : (s.completed_ms - s.due_ms) * 1e6);
  return { planned: all.length, success: success.length, failures: all.length - success.length,
    success_percent: 100 * success.length / all.length, api: quantiles(api), scheduled: quantiles(scheduled),
    ...(system === "es" && all.some(s => s.ordinal < 400) ? { average_rpcs: success.reduce((n,s)=>n+s.rpcs,0)/success.length,
      average_response_json_bytes: success.reduce((n,s)=>n+s.response_json_bytes,0)/success.length } : {}),
  };
};
const queries = Object.fromEntries(queryFamilies.map(f => [f, {
  zig: family(zig.filter(s => s.ordinal < 400 && s.family === f), "zig"),
  es_application_join: family(es.filter(s => s.ordinal < 400 && s.family === f), "es"),
}]));
const updates = Object.fromEntries(["relation_patch", "value_patch"].map(f => [f, {
  zig: family(zig.filter(s => s.family === f), "zig"),
  es: family(es.filter(s => s.family === f), "es"),
}]));
const zi = JSON.parse(fs.readFileSync(`${zigDirectory}/summary.json`)).initial_load;
const ei = JSON.parse(fs.readFileSync(`${esDirectory}/ingest.json`));
const load = {
  zig: { entities: zi.applied, fresh_seconds: zi.search_visible_ms / 1000, durable_seconds: zi.durable_observation_ms / 1000, edges_per_second: zi.applied === ei.documents ? ei.edges * 1000 / zi.search_visible_ms : null },
  es: { entities: ei.documents, edges: ei.edges, fresh_seconds: ei.fresh_ms / 1000, durable_seconds: ei.durable_ms / 1000, edges_per_second: ei.edges * 1000 / ei.fresh_ms },
};
fs.writeFileSync(output, JSON.stringify({ load, queries, updates, sources: { zigDirectory, esDirectory } }, null, 2));
console.log(JSON.stringify({ load, queries: Object.fromEntries(Object.entries(queries).map(([k,v]) => [k, {zig_p95: v.zig.api.p95_ms, zig_success: v.zig.success_percent, es_p95: v.es_application_join.api.p95_ms, es_success: v.es_application_join.success_percent}])), updates }, null, 2));
