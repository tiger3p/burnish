// Reproducible workload source. No requests are sent from JavaScript.
import { open, mkdir, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { vectorFields, vectorDefinitions, vectorQuery } from "./vectors.mjs";
export const keyBytes = (n) => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(BigInt(n));
  return [...b];
};
export const keyId = (kind, key) =>
  `${kind}:${Buffer.from(key).toString("hex")}`;
export function entity(g, counts) {
  const [A, B, C] = counts,
    N = A + B + C;
  const kind = g < A ? "A" : g < A + B ? "B" : "C",
    n = g - (kind === "A" ? 0 : kind === "B" ? A : A + B);
  const token = (t) => `w${String((17 * g + 31 * t) % 4096).padStart(7, "0")}`;
  const fields = {
    title: Array.from({ length: 8 }, (_, t) => token(t)).join(" "),
    body: Array.from({ length: 96 }, (_, t) => token(t)).join(" "),
    price: (37 * g) % 100000,
    stock: (13 * g) % 1000,
    status: g % 4,
    category: g % 1000,
    updated_at: g,
  };
  const target = (k, n) => ({ kind: k, key: { $bytes: keyBytes(n) } }),
    references = {};
  if (kind === "B")
    references.to_a = Array.from(
      new Set(Array.from({ length: 10 }, (_, j) => (n + 1009 * j) % A)),
      (n) => target("A", n),
    );
  if (kind === "C") {
    references.to_b = Array.from(
      new Set(Array.from({ length: 10 }, (_, j) => (n + 3001 * j) % B)),
      (n) => target("B", n),
    );
    references.to_a = [
      target("A", n % A),
      ...(n < Math.floor((C * 2) / 3) ? [target("A", (n + 5003) % A)] : []),
    ];
  }
  return {
    family: "seed",
    mutation: {
      operation: "put",
      key: { kind, key: keyBytes(n) },
      identity: `seed-${g}`,
      body: { fields, references },
    },
  };
}
const field = (name, kind = "i64") => ({ name, kind });
const cmp = (i, op, n) => ({
  compare: { left: { field: i }, op, right: { signed: n } },
});
const all = { match_all: {} };
function conjunction(predicates) {
  const nodes = [];
  let root = null;
  for (const predicate of predicates) {
    const index = nodes.push(predicate) - 1;
    if (root !== null)
      root = nodes.push({ conjunction: { left: root, right: index } }) - 1;
    else root = index;
  }
  return nodes;
}
export function query(family, q) {
  const search = { query: all, limit: 10, mode: { nrt: {} } };
  const values = (names, predicates, order = []) => ({
    fields: names.map((n) => field(n)),
    predicates: conjunction(predicates),
    order,
  });
  if (family === "text" || family === "mixed")
    search.query = {
      term: { field: "body", value: `w${String(q % 4096).padStart(7, "0")}` },
    };
  if (
    ["value", "mixed", "join1", "join2", "joinN", "aggregate"].includes(family)
  ) {
    search.analytics = values(
      ["category", "status", "price"],
      q % 3 === 0
        ? [cmp(0, "eq", q % 1000)]
        : q % 3 === 1
          ? [cmp(1, "eq", q % 4)]
          : [cmp(0, "eq", q % 1000), cmp(1, "eq", q % 4)],
      [{ key: { value: { field: 2 } } }],
    );
  }
  if (family === "aggregate")
    search.analytics.aggregates = [{ kind: "sum", binding: { field: 2 } }];
  if (family === "join1") {
    search.kinds = ["B"];
    search.analytics = values(
      ["category", "price"],
      [cmp(0, "eq", q % 1000)],
      [{ key: { value: { field: 1 } } }],
    );
    search.relations = {
      stages: [
        {
          field: "to_a",
          target_kind: "A",
          values: values(
            ["status", "price"],
            [cmp(0, "eq", q % 4), cmp(1, "lt", 50000)],
          ),
        },
      ],
      conditions: [{ exists: { stage: 0 } }],
      root: 0,
    };
  }
  if (family === "join2") {
    search.kinds = ["C"];
    search.analytics = values(
      ["category", "price"],
      [cmp(0, "eq", q % 1000)],
      [{ key: { value: { field: 1 } } }],
    );
    search.relations = {
      stages: [
        {
          field: "to_b",
          target_kind: "B",
          values: values(["stock"], [cmp(0, "gt", 100)]),
        },
        {
          input: 0,
          field: "to_a",
          target_kind: "A",
          values: values(["status"], [cmp(0, "eq", q % 4)]),
        },
      ],
      conditions: [
        { exists: { stage: 1 } },
        { exists: { stage: 0, where: 0 } },
      ],
      root: 1,
    };
  }
  if (family === "joinN") {
    search.kinds = ["A"];
    search.analytics = values(["category"], [cmp(0, "lt", 10)]);
    search.relations = {
      stages: [
        { field: "to_a", direction: "incoming", target_kind: "B" },
        { input: 0, field: "to_b", direction: "incoming", target_kind: "C" },
        { input: 1, field: "to_a", target_kind: "A" },
      ],
      conditions: [
        { exists: { stage: 2 } },
        { exists: { stage: 1, where: 0 } },
        { exists: { stage: 0, where: 1 } },
      ],
      root: 2,
    };
  }
  return { family, search };
}
export async function generate(
  directory,
  { entities = 100000, requests = 390000, profile = "capabilities" } = {},
) {
  if (
    ![
      "capabilities",
      "online-mixed",
      "dense-mixed",
      "ranking-capabilities",
    ].includes(profile)
  )
    throw Error("Unknown workload profile");
  if (["online-mixed", "dense-mixed"].includes(profile) && entities < 200)
    throw Error("Relation replacement needs an unconnected target");
  if (
    !Number.isSafeInteger(entities) ||
    entities < 100 ||
    entities % 100 !== 0 ||
    !Number.isSafeInteger(requests) ||
    requests < 1
  )
    throw Error("Invalid workload size");
  const gcd = (a, b) => (b ? gcd(b, a % b) : a);
  if (gcd(7919, entities) !== 1)
    throw Error("Entity count must preserve the declared permutation");
  await mkdir(directory, { recursive: true });
  const counts = [entities / 10, (3 * entities) / 10, (6 * entities) / 10],
    seedPath = resolve(directory, "seed.jsonl"),
    loadPath = resolve(directory, "load.jsonl");
  let edges = 0;
  const seed = await open(seedPath, "w");
  try {
    for (let i = 0; i < entities; i++) {
      const g = (7919 * i + 17) % entities;
      const row = entity(g, counts);
      if (profile === "dense-mixed" || profile === "ranking-capabilities")
        Object.assign(
          row.mutation.body.fields,
          vectorFields(g, profile === "ranking-capabilities"),
        );
      edges += Object.values(row.mutation.body.references).reduce(
        (n, v) => n + v.length,
        0,
      );
      await seed.write(JSON.stringify(row) + "\n");
    }
  } finally {
    await seed.close();
  }
  // Expanded capability families are separate from the normative 650/s mix.
  const normal = [
    "value_patch",
    "relation_patch",
    "value_patch",
    "relation_patch",
    ...Array(10).fill("text"),
    ...Array(8).fill("value"),
    "mixed",
    "mixed",
    "join1",
    "join2",
  ];
  const changedSlots = new Map(),
    patchOrdinals = { A: 0, B: 0, C: 0 },
    relationOrdinals = { B: 0, C: 0 };
  const capability = [
    "text",
    "value",
    "mixed",
    "join1",
    "join2",
    "joinN",
    "aggregate",
  ];
  const ordinals = {};
  const load = await open(loadPath, "w");
  try {
    for (let i = 0; i < requests; i++) {
      const denseNormal = [
        ...normal.slice(0, 4),
        ...Array(8).fill("text"),
        ...Array(8).fill("value"),
        "exact_dense",
        "ann",
        "mixed",
        "vector_mixed",
        "join1",
        "join2",
      ];
      const cycle =
        profile === "ranking-capabilities"
          ? [
              "exact_dense",
              "ann",
              "vector_mixed",
              "sparse",
              "multi",
              "hybrid",
              "provider",
              "model",
            ]
          : profile === "dense-mixed"
            ? denseNormal
            : profile === "online-mixed"
              ? normal
              : capability;
      const family = cycle[i % cycle.length],
        q = ordinals[family] ?? 0;
      ordinals[family] = q + 1;
      let row;
      if (family === "value_patch") {
        const kind = ["A", "B", "B", "C", "C"][q % 5],
          n = patchOrdinals[kind]++,
          M = counts["ABC".indexOf(kind)],
          child = (7919 * n + 17) % M,
          g =
            child +
            (kind === "A"
              ? 0
              : kind === "B"
                ? counts[0]
                : counts[0] + counts[1]);
        const name = n % 2 === 0 ? "price" : "stock",
          value =
            (name === "price" ? (37 * g) % 100000 : (13 * g) % 1000) + n + 1;
        row = {
          family,
          mutation: {
            operation: "patch",
            key: { kind, key: keyBytes(child) },
            identity: "value-" + q,
            body: { fields: { [name]: value } },
          },
        };
      } else if (family === "relation_patch") {
        const kind = q % 2 === 0 ? "B" : "C",
          n = relationOrdinals[kind]++,
          M = counts["ABC".indexOf(kind)],
          targetKind = kind === "B" ? "A" : "B",
          T = counts["ABC".indexOf(targetKind)],
          step = kind === "B" ? 1009 : 3001,
          field = kind === "B" ? "to_a" : "to_b",
          child = (7919 * n + 17) % M,
          slot = 1 + (Math.floor(n / M) % 9),
          id = kind + ":" + child;
        const slots =
            changedSlots.get(id) ??
            Array.from({ length: 10 }, (_, j) => (child + step * j) % T),
          before = slots[slot];
        let after = (before + n + 1) % T;
        while (slots.includes(after)) after = (after + 1) % T;
        slots[slot] = after;
        changedSlots.set(id, slots);
        row = {
          family,
          mutation: {
            operation: "patch",
            key: { kind, key: keyBytes(child) },
            identity: "relation-" + q,
            body: {
              reference_edits: [
                {
                  field,
                  target: {
                    kind: targetKind,
                    key: { $bytes: keyBytes(before) },
                  },
                  present: false,
                },
                {
                  field,
                  target: {
                    kind: targetKind,
                    key: { $bytes: keyBytes(after) },
                  },
                  present: true,
                },
              ],
            },
          },
        };
      } else if (
        [
          "exact_dense",
          "ann",
          "vector_mixed",
          "sparse",
          "multi",
          "hybrid",
          "provider",
          "model",
        ].includes(family)
      ) {
        row = { family, search: { query: all, limit: 10, mode: { nrt: {} } } };
        const exact = vectorQuery(family, q);
        if (q % 2 || family === "vector_mixed")
          row.search.analytics = {
            fields: [field("status")],
            predicates: [cmp(0, "eq", q % 4)],
          };
        if (family === "ann" || family === "hybrid" || family === "model") {
          const branches = [];
          if (family === "hybrid")
            branches.push({
              source: {
                lexical: {
                  nodes: [
                    {
                      term: {
                        field: "body",
                        value: "w" + String(q % 4096).padStart(7, "0"),
                      },
                    },
                  ],
                  root: 0,
                },
              },
              size: 20,
            });
          branches.push({
            source: { vector: exact },
            size: family === "ann" ? 10 : 40,
            navigation: {
              mode: family === "ann" ? "ann" : "exact",
              ...(family === "ann" ? { ef_search: 64 } : {}),
            },
          });
          row.search.window = {
            branches,
            fusion: { rrf: 60 },
            size: family === "model" ? 40 : 10,
          };
          if (family === "model")
            row.search.window.rerank = [
              {
                name: "fixture-price",
                version: 1,
                features: [
                  { value: { field: 0 } },
                  { stored: "title" },
                  { vector: "dense" },
                ],
                keep: 40,
              },
            ];
          if (family === "model")
            row.search.analytics = { fields: [field("price")] };
        } else if (family === "provider")
          row.search.query = {
            plan: {
              nodes: [
                {
                  term: {
                    field: "body",
                    value: "w" + String(q % 4096).padStart(7, "0"),
                  },
                },
              ],
              root: 0,
              similarity: { provider: { name: "fixture-live", version: 1 } },
            },
          };
        else row.search.vector = exact;
      } else
        row = query(
          family,
          q +
            (profile === "capabilities" && family === "join1"
              ? counts[0] % 1000
              : profile === "capabilities" && family === "join2"
                ? (counts[0] + counts[1]) % 1000
                : 0),
        );
      await load.write(JSON.stringify(row) + "\n");
    }
  } finally {
    await load.close();
  }
  const fields = ["title", "body"]
    .map((name) => ({ name, type: "text", analyzer: "whitespace" }))
    .concat(
      ["price", "stock", "status", "category", "updated_at"].map((name) => ({
        name,
        type: "i64",
      })),
    );
  if (profile === "dense-mixed" || profile === "ranking-capabilities")
    fields.push(...vectorDefinitions(profile === "ranking-capabilities"));
  const pageCases = [
    {
      query: all,
      limit: 10,
      mode: { fresh: {} },
      analytics: {
        fields: [field("price")],
        order: [{ key: { value: { field: 0 } } }],
        projection: [{ field: 0 }],
        aggregates: [{ kind: "sum", binding: { field: 0 } }],
      },
    },
  ];
  if (profile === "ranking-capabilities") {
    for (const modeled of [false, true])
      pageCases.push({
        query: all,
        limit: 10,
        mode: { fresh: {} },
        analytics: { fields: [field("price")] },
        window: {
          branches: [
            {
              source: { vector: vectorQuery("exact_dense", 3) },
              size: 40,
              navigation: { mode: "exact" },
            },
          ],
          fusion: { rrf: 60 },
          size: 40,
          ...(modeled
            ? {
                rerank: [
                  {
                    name: "fixture-price",
                    version: 1,
                    features: [
                      { value: { field: 0 } },
                      { stored: "title" },
                      { vector: "dense" },
                    ],
                    keep: 40,
                  },
                ],
              }
            : {}),
        },
      });
  }
  const manifest = {
    page_cases: pageCases,
    schema: 1,
    profile:
      profile === "ranking-capabilities"
        ? "ranking-capabilities"
        : profile === "dense-mixed"
          ? "dense-relations-online-mixed"
          : profile === "online-mixed"
            ? "text-relations-online-mixed"
            : "text-relations-capabilities",
    entities,
    counts,
    edges,
    requests,
    seed_count: entities,
    seed_input: seedPath,
    load_input: loadPath,
    definitions: ["A", "B", "C"].map((kind) => ({
      kind,
      fields,
      references:
        kind === "A"
          ? []
          : kind === "B"
            ? [{ name: "to_a", target_kind: "A" }]
            : [
                { name: "to_a", target_kind: "A" },
                { name: "to_b", target_kind: "B" },
              ],
    })),
    families: ordinals,
  };
  await writeFile(
    resolve(directory, "workload.json"),
    JSON.stringify(manifest, null, 2),
  );
  return manifest;
}
if (import.meta.url === `file://${process.argv[1]}`)
  console.log(
    JSON.stringify(
      await generate(resolve(process.argv[2]), {
        entities: Number(process.argv[3] ?? 100000),
        requests: Number(process.argv[4] ?? 390000),
        profile: process.argv[5] ?? "capabilities",
      }),
    ),
  );
