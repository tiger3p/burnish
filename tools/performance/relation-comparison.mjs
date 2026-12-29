// Fixed entity population; edge density is the independent input dimension.
import { mkdir, open, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { entity, keyBytes } from "./workload.mjs";

export function relationQuery(hops, ordinal) {
  const cycle = [
    { field: "to_a", direction: "incoming", target_kind: "B" },
    { field: "to_b", direction: "incoming", target_kind: "C" },
    { field: "to_a", target_kind: "A" },
  ];
  const stages = Array.from({ length: hops }, (_, i) => ({
    ...cycle[i % cycle.length], ...(i ? { input: i - 1 } : {}),
  }));
  stages.at(-1).values = {
    fields: [{ name: "category", kind: "i64" }, { name: "price", kind: "i64" }],
    predicates: [
      { compare: { left: { field: 0 }, op: "eq", right: { signed: ordinal % 1000 } } },
      { compare: { left: { field: 1 }, op: "lt", right: { signed: 50000 } } },
      { conjunction: { left: 0, right: 1 } },
    ],
  };
  const conditions = Array.from({ length: hops }, (_, i) => ({
    exists: { stage: hops - 1 - i, ...(i ? { where: i - 1 } : {}) },
  }));
  return {
    family: `hop${hops}${ordinal % 4 === 3 ? "_wide" : ""}`,
    search: {
      query: { match_all: {} }, kinds: ["A"], limit: 10, mode: { nrt: {} },
      analytics: {
        fields: [{ name: "category", kind: "i64" }, { name: "price", kind: "i64" }],
        predicates: [{ compare: { left: { field: 0 }, op: ordinal % 4 === 3 ? "lt" : "eq", right: { signed: ordinal % 4 === 3 ? 100 : ordinal % 1000 } } }],
        order: [{ key: { value: { field: 1 } } }],
      },
      relations: { stages, conditions, root: hops - 1 },
    },
  };
}

export async function generateRelations(directory, fanout = 10) {
  if (!Number.isSafeInteger(fanout) || fanout < 1 || fanout > 1000) throw Error("Fixture fanout must be 1..1000");
  directory = resolve(directory);
  await mkdir(directory, { recursive: false });
  const counts = [10000, 30000, 60000], seedPath = resolve(directory, "seed.jsonl");
  const seed = await open(seedPath, "wx");
  let edges = 0;
  try {
    for (let i = 0; i < 100000; i++) {
      const g = (7919 * i + 17) % 100000, row = entity(g, counts);
      const kind = row.mutation.key.kind;
      if (kind !== "A") {
        const n = g - (kind === "B" ? 10000 : 40000);
        const field = kind === "B" ? "to_a" : "to_b", target = kind === "B" ? "A" : "B";
        const count = kind === "B" ? 10000 : 30000, step = kind === "B" ? 1009 : 3001;
        row.mutation.body.references[field] = Array.from({ length: fanout }, (_, j) => ({
          kind: target, key: { $bytes: keyBytes((n + step * j) % count) },
        }));
      }
      edges += Object.values(row.mutation.body.references).reduce((n, v) => n + v.length, 0);
      await seed.write(JSON.stringify(row) + "\n");
    }
  } finally { await seed.close(); }
  const fields = ["title", "body"].map(name => ({ name, type: "text", analyzer: "whitespace" }))
    .concat(["price", "stock", "status", "category", "updated_at"].map(name => ({ name, type: "i64" })));
  const base = {
    schema: 1, profile: "relation-comparison", entities: 100000, counts, edges, fanout,
    seed_count: 100000, seed_input: seedPath, page_probe_enabled: false, seed_mode: "set",
    definitions: ["A", "B", "C"].map(kind => ({ kind, fields, references: kind === "A" ? [] :
      kind === "B" ? [{ name: "to_a", target_kind: "A" }] :
        [{ name: "to_a", target_kind: "A" }, { name: "to_b", target_kind: "B" }] })),
  };
  // Identical fixed request counts, rather than running until each loader finishes.
  const load = [];
  for (let q = 0; q < 100; q++) for (const h of [1, 2, 3, 4]) load.push(relationQuery(h, q));
  for (let q = 0; q < 100; q++) {
    const child = (7919 * q + 17) % 30000, targets = new Set(Array.from({ length: fanout }, (_, j) => (child + 1009 * j) % 10000));
    const before = child % 10000;
    let after = (before + 1) % 10000;
    while (targets.has(after)) after = (after + 1) % 10000;
    load.push({ family: "relation_patch", mutation: { operation: "patch", key: { kind: "B", key: keyBytes(child) }, identity: `relation-${q}`, body: {
      reference_edits: [
        { field: "to_a", target: { kind: "A", key: { $bytes: keyBytes(before) } }, present: false },
        { field: "to_a", target: { kind: "A", key: { $bytes: keyBytes(after) } }, present: true },
      ],
    } } });
    const n = (7919 * q + 17) % 10000;
    load.push({ family: "value_patch", mutation: { operation: "patch", key: { kind: "A", key: keyBytes(n) }, identity: `target-${q}`, body: { fields: { price: ((37 * n) % 100000 + 50000) % 100000 } } } });
  }
  // Recheck the graph after independent source and target changes.
  for (let q = 0; q < 5; q++) for (const h of [1, 2, 3, 4]) load.push(relationQuery(h, q));
  const loadPath = resolve(directory, "load.jsonl"), families = {};
  for (const row of load) families[row.family] = (families[row.family] ?? 0) + 1;
  await writeFile(loadPath, load.map(row => JSON.stringify(row)).join("\n") + "\n");
  const scenario = { ...base, requests: load.length, load_input: loadPath, families };
  await writeFile(resolve(directory, "scenario.json"), JSON.stringify(scenario, null, 2));
  return scenario;
}
if (import.meta.url === `file://${process.argv[1]}`)
  console.log(JSON.stringify(await generateRelations(process.argv[2], Number(process.argv[3] ?? 10))));
