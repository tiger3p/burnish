import test from "node:test";
import assert from "node:assert/strict";
import { Oracle, mutationVersion, verify, parseOracleJson, stringifyOracleJson } from "./oracle.mjs";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { keyBytes, keyId, entity } from "./workload.mjs";
const put = (kind, n, fields = {}, references = {}) => ({
  operation: "put",
  identity: `put-${kind}-${n}`,
  key: { kind, key: keyBytes(n) },
  body: { fields, references },
});
test("E replay distinguishes explicit no-effect outcomes from ambiguous failures", () => {
  assert.equal(mutationVersion({ success: true, version: 7 }), 7);
  assert.equal(mutationVersion({ resolution: "applied", version: 9 }), 9);
  assert.equal(mutationVersion({ status: "not_accepted" }), null);
  assert.equal(mutationVersion({ status: "rejected" }), null);
  assert.equal(mutationVersion({ resolution: "rejected" }), null);
  assert.throws(() => mutationVersion({ status: "observation_failed", code: "resource_exhausted" }), /UnresolvedMutationLedger/);
  assert.throws(() => mutationVersion({ resolution: "unresolved" }), /UnresolvedMutationLedger/);
  const omitted = { failure: "ArrivalExpired", submitted_ns: 0, outcome_unknown: false, resolution: "none", status: null };
  assert.equal(mutationVersion(omitted), null);
  assert.throws(() => mutationVersion({ ...omitted, submitted_ns: 1 }), /UnresolvedMutationLedger/);
  assert.throws(() => mutationVersion({ ...omitted, outcome_unknown: true }), /UnresolvedMutationLedger/);
  assert.throws(() => mutationVersion({ failure: "ArrivalExpired" }), /UnresolvedMutationLedger/);
});
test("reference follows logical key across deletion and recreation at explicit cuts", () => {
  const o = new Oracle();
  const b = put(
    "B",
    0,
    { price: 2 },
    { parent: [{ kind: "A", key: { $bytes: keyBytes(0) } }] },
  );
  o.apply(b, 1);
  const search = {
    query: { match_all: {} },
    kinds: ["B"],
    limit: 10,
    relations: {
      stages: [{ field: "parent", target_kind: "A" }],
      conditions: [{ exists: { stage: 0 } }],
      root: 0,
    },
  };
  assert.equal(o.search(search).count, 0);
  o.apply(put("A", 0), 2);
  assert.equal(o.search(search).count, 1);
  o.apply(
    {
      operation: "delete",
      identity: "remove",
      key: { kind: "A", key: keyBytes(0) },
    },
    3,
  );
  assert.equal(o.search(search).count, 0);
  o.apply({ ...put("A", 0), identity: "recreate" }, 4);
  assert.equal(o.search(search).count, 1);
});
test("shared batch version and duplicate receipt apply exactly once; sort and sum use all matches", () => {
  const o = new Oracle();
  const x = put("A", 2, { price: 7 }),
    y = put("A", 1, { price: 3 });
  o.apply(x, 5);
  o.apply(y, 5);
  o.apply(x, 5);
  const r = o.search({
    query: { match_all: {} },
    limit: 1,
    analytics: {
      fields: [{ name: "price", kind: "i64" }],
      order: [{ key: { value: { field: 0 } } }],
      aggregates: [{ kind: "sum", binding: { field: 0 } }],
    },
  });
  assert.equal(r.count, 2);
  assert.equal(r.hits[0].id, keyId("A", keyBytes(1)));
  assert.equal(r.aggregates[0].sum, 10);
});
test("normative fixture gives 10 targets per B and exact large profile counts", () => {
  const row = entity(10000, [10000, 30000, 60000]);
  assert.equal(row.mutation.key.kind, "B");
  assert.equal(row.mutation.body.references.to_a.length, 10);
  assert.equal(row.mutation.body.fields.body.length, 863);
  assert.equal(row.mutation.body.fields.title.length, 71);
});

test("predicate DAG consumes its final root, including disjunction and explicit AND", () => {
  const oracle = new Oracle();
  const doc = { fields: { price: 5 }, references: {} };
  const atoms = [
    { compare: { left: { field: 0 }, right: { signed: 99 }, op: "eq" } },
    { compare: { left: { field: 0 }, right: { signed: 5 }, op: "eq" } },
  ];
  assert.equal(
    oracle.values(doc, {
      fields: [{ name: "price" }],
      predicates: [...atoms, { disjunction: { left: 0, right: 1 } }],
    }),
    true,
  );
  assert.equal(
    oracle.values(doc, {
      fields: [{ name: "price" }],
      predicates: [...atoms, { conjunction: { left: 0, right: 1 } }],
    }),
    false,
  );
});

test("independent vector score and global RRF use live corpus before value eligibility", () => {
  const o = new Oracle();
  o.apply(
    put("A", 0, {
      dense: [1, 0],
      sparse: { indices: [1], values: [1] },
      multi: [
        [1, 0],
        [0, 1],
      ],
      price: 1,
    }),
    1,
  );
  o.apply(
    put("A", 1, {
      dense: [0, 1],
      sparse: { indices: [2], values: [2] },
      multi: [[0, 1]],
      price: 2,
    }),
    2,
  );
  const base = { query: { match_all: {} }, limit: 2 };
  const dense = o.search({
    ...base,
    vector: { field: "dense", scoring: { nearest: { dense: [1, 0] } } },
  });
  assert.equal(dense.hits[0].score, 1);
  assert.equal(dense.hits[1].score, 0.5);
  const sparse = o.search({
    ...base,
    vector: {
      field: "sparse",
      scoring: { nearest: { sparse: { indices: [1, 2], values: [1, 1] } } },
    },
  });
  assert.equal(sparse.hits[0].id, keyId("A", keyBytes(1)));
  assert.ok(Math.abs(sparse.hits[0].score - 2 * Math.log(2)) < 1e-6);
  const multi = o.search({
    ...base,
    vector: {
      field: "multi",
      scoring: { nearest: { multi_dense: { values: [1, 0, 0, 1], rows: 2 } } },
    },
  });
  assert.equal(multi.hits[0].score, 2);
  const window = o.search({
    ...base,
    window: {
      branches: [
        {
          source: {
            vector: { field: "dense", scoring: { nearest: { dense: [1, 0] } } },
          },
          size: 2,
        },
      ],
      fusion: { rrf: 60 },
      size: 1,
    },
    analytics: {
      fields: [{ name: "price" }],
      aggregates: [{ kind: "sum", binding: { field: 0 } }],
    },
  });
  assert.equal(window.count, 2);
  assert.equal(window.hits.length, 1);
  assert.equal(window.aggregates[0].sum, 3);
  assert.ok(Math.abs(window.hits[0].score - 1 / 61) < 1e-8);
});

test("set ordinal identity and online RequestKey occupy distinct namespaces", () => {
  const oracle = new Oracle();
  oracle.apply({ ...put("A", 0), identity: "0", identity_scope: "ingest" }, 1);
  oracle.apply({ ...put("A", 1), identity: "0" }, 2);
  assert.equal(oracle.entities.size, 2);
});

test("recorded E replay keeps omitted arrival evidence through sample projection", async () => {
  const directory = await mkdtemp(join(tmpdir(), "burnish-oracle-"));
  try {
    const seed = join(directory, "seed.jsonl"), load = join(directory, "load.jsonl");
    await writeFile(seed, JSON.stringify({ mutation: put("A", 0, { price: 2 }) }) + "\n");
    await writeFile(load, JSON.stringify({ mutation: put("A", 1, { price: 3 }) }) + "\n");
    await writeFile(join(directory, "samples.jsonl"), [
      { kind: "seed", success: true, version: 1 },
      { kind: "scenario", ordinal: 0, success: false, failure: "ArrivalExpired", submitted_ns: 0, outcome_unknown: false, resolution: "none", status: null },
      { kind: "barrier", ordinal: 0, success: true, cut: 1, count: 1 },
    ].map(JSON.stringify).join("\n") + "\n");
    await writeFile(join(directory, "samples.jsonl.results"), "");
    const result = await verify(directory, { seed_mode: "single", input_line_bytes: 4096, seed_input: seed, load_input: load, seed_count: 1 });
    assert.equal(result.status, "pass");
    assert.equal(result.verified, 1);
  } finally {
    await rm(directory, { recursive: true });
  }
});

test('relation text and value must match the same target; phrase and Boolean filters preserve correlation', () => {
  const o = new Oracle();
  o.apply(put('A', 0, { title: 'root' }, { link: [0, 1].map(n => ({ kind: 'B', key: keyBytes(n) })) }), 1);
  o.apply(put('B', 0, { body: 'fresh red apple', price: 90 }), 2);
  o.apply(put('B', 1, { body: 'fresh green apple', price: 10 }), 3);
  const query = { plan: { nodes: [{ phrase: { field: 'body', terms: ['red', 'apple'] } }], root: 0 } };
  const search = { query: { term: { field: 'title', value: 'root' } }, kinds: ['A'], limit: 10,
    relations: { stages: [{ field: 'link', target_kind: 'B', query: query.plan,
      values: { fields: [{ name: 'price' }], predicates: [{ compare: { left: { field: 0 }, op: 'lt', right: { signed: 20 } } }] } }],
      conditions: [{ exists: { stage: 0 } }], root: 0 } };
  assert.equal(o.search(search).count, 0);
  search.relations.stages[0].values = {};
  assert.equal(o.search(search).count, 1);
  query.plan = { nodes: [{ term: { field: 'body', value: 'fresh' } }, { term: { field: 'body', value: 'red' } },
    { boolean: { must: [0], must_not: [1] } }], root: 2 };
  search.relations.stages[0].query = query.plan;
  search.relations.stages[0].values = { fields: [{ name: 'price' }], predicates: [{ compare: { left: { field: 0 }, op: 'lt', right: { signed: 20 } } }] };
  assert.equal(o.search(search).count, 1);
  query.plan.nodes.push({ expansion: { field: 'body', text: 'a' } }); query.plan.root = 3;
  assert.throws(() => o.search(search), /OracleExpansionUnsupported/);
});

test('constant phrase ranking, Boolean minimum and unsupported phrase score are explicit', () => {
  const o = new Oracle();
  o.apply(put('A', 0, { body: 'red apple red' }), 1);
  o.apply(put('A', 1, { body: 'apple red' }), 2);
  const q = { plan: { nodes: [{ phrase: { field: 'body', terms: ['red', 'apple'] } }, { constant_score: 0 }], root: 1 } };
  assert.equal(o.search({ query: q, limit: 10 }).count, 1);
  q.plan.root = 0;
  assert.throws(() => o.search({ query: q, limit: 10 }), /OracleLexicalScoreUnsupported/);
});

test('stored norm rounding and full prefix dictionary limits are independent of eligibility', async () => {
  const { normLength, LexicalCorpus } = await import('./lexical-oracle.mjs');
  assert.equal(normLength(40), 40); assert.equal(normLength(41), 40);
  assert.equal(normLength(96), 96); assert.equal(normLength(100), 96); assert.equal(normLength(104), 104);
  const docs = [{ kind: 'A', fields: { body: 'alpha' } }, { kind: 'A', fields: { body: 'alpine' } }];
  const c = new LexicalCorpus(docs), q = { plan: { nodes: [{ expansion: { kind: 'prefix', field: 'body', text: 'al', limit: 2 } }], root: 0 } };
  assert.equal(c.prepare(q).matches(docs[0]), true);
  q.plan.nodes[0].expansion.limit = 1;
  assert.throws(() => c.prepare(q).matches(docs[0]), /OracleExpansionLimitExceeded/);
});

test('explicit fuzzy fixture uses insertion deletion substitution without transposition', async () => {
  const { editDistance, LexicalCorpus } = await import('./lexical-oracle.mjs');
  assert.equal(editDistance('group0', 'grouq0'), 1);
  assert.equal(editDistance('ab', 'ba'), 2);
  assert.equal(editDistance('', 'ab'), 2);
  const documents = [{ kind: 'A', fields: { body: 'group0' } }, { kind: 'A', fields: { body: 'group1' } }];
  const q = new LexicalCorpus(documents).prepare({ plan: { nodes: [{ expansion: { kind: 'fuzzy', field: 'body', text: 'grouq0', max_edits: 1, transpositions: false, limit: 8 } }], root: 0 } });
  assert.equal(q.matches(documents[0]), true);
  assert.equal(q.matches(documents[1]), false);
});

test("ZS-360: 64-bit HLC BigInt cut/view parse and serialize cleanly without precision loss", () => {
  const raw = '{"cut":1184567890123456789,"view":1184567890123456791,"version":18446744073709551615}';
  const parsed = parseOracleJson(raw);
  assert.equal(parsed.cut, 1184567890123456789n);
  assert.equal(parsed.view, 1184567890123456791n);
  assert.equal(parsed.version, 18446744073709551615n);
  const serialized = stringifyOracleJson(parsed);
  assert.equal(
    serialized,
    '{"cut":"1184567890123456789","view":"1184567890123456791","version":"18446744073709551615"}',
  );
});

async function runFaultInjection({ search, observedSearch }) {
  const directory = await mkdtemp(join(tmpdir(), "burnish-oracle-fi-"));
  try {
    const seed = join(directory, "seed.jsonl"), load = join(directory, "load.jsonl");
    await writeFile(seed, [
      { mutation: put("A", 0, { body: "alpha beta", price: 10, dense: [1, 0] }) },
      { mutation: put("A", 1, { body: "alpha alpha", price: 20, dense: [0.9, 0.1] }) },
      { mutation: put("A", 2, { body: "gamma", price: 30, dense: [0, 1] }) },
    ].map(JSON.stringify).join("\n") + "\n");
    await writeFile(load, JSON.stringify({ family: "fi", search }) + "\n");
    await writeFile(join(directory, "samples.jsonl"), [
      { kind: "seed", ordinal: 0, success: true, version: 1 },
      { kind: "seed", ordinal: 1, success: true, version: 2 },
      { kind: "seed", ordinal: 2, success: true, version: 3 },
      { kind: "barrier", ordinal: 0, success: true, cut: 3, count: 3 },
      { kind: "scenario", ordinal: 0, family: "fi", success: true, submitted_ns: 1, completed_ns: 2, cut: 3, oracle_selected: true },
    ].map(JSON.stringify).join("\n") + "\n");
    await writeFile(join(directory, "samples.jsonl.results"), JSON.stringify({ sample: 4, value: { search: observedSearch } }) + "\n");
    return await verify(directory, { seed_mode: "single", input_line_bytes: 4096, seed_input: seed, load_input: load, seed_count: 3 });
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

test("P0-3 fault injection: verify() rejects corrupted count, order, key, score, aggregate, projection, ANN recall, and silent ANN fallback", async () => {
  const baseSearch = {
    query: { term: { field: "body", value: "alpha" } },
    kinds: ["A"],
    limit: 2,
    analytics: {
      fields: [{ name: "price" }],
      order: [{ key: { value: { field: 0 } } }],
      projection: [{ field: 0 }],
      aggregates: [{ kind: "sum", binding: { field: 0 } }],
    },
  };
  const oracle = new Oracle();
  oracle.apply(put("A", 0, { body: "alpha beta", price: 10, dense: [1, 0] }), 1);
  oracle.apply(put("A", 1, { body: "alpha alpha", price: 20, dense: [0.9, 0.1] }), 2);
  oracle.apply(put("A", 2, { body: "gamma", price: 30, dense: [0, 1] }), 3);
  const exp = oracle.search(baseSearch);
  const goodObserved = () => ({
    count: exp.count,
    cut: 3,
    hits: [
      { kind: [65], key: keyBytes(0), score: exp.hits[0].score, values: [{ signed: 10 }] },
      { kind: [65], key: keyBytes(1), score: exp.hits[1].score, values: [{ signed: 20 }] },
    ],
    aggregates: [{ count: 2, documents: 2, missing: 0, sum: { signed: 30 } }],
  });

  // Baseline positive passes (1 barrier + 1 scenario query verified)
  const baseline = await runFaultInjection({ search: baseSearch, observedSearch: goodObserved() });
  assert.equal(baseline.status, "pass");
  assert.equal(baseline.verified, 2);

  // 1. Wrong count
  const badCount = goodObserved(); badCount.count = 999;
  const rCount = await runFaultInjection({ search: baseSearch, observedSearch: badCount });
  assert.equal(rCount.status, "fail");
  assert.ok(rCount.failures[0].problems.includes("count"));

  // 2. Swapped hit order
  const badOrder = goodObserved(); badOrder.hits.reverse();
  const rOrder = await runFaultInjection({ search: baseSearch, observedSearch: badOrder });
  assert.equal(rOrder.status, "fail");
  assert.ok(rOrder.failures[0].problems.includes("keys/order"));

  // 3. Fake key
  const badKey = goodObserved(); badKey.hits[0].key = keyBytes(2);
  const rKey = await runFaultInjection({ search: baseSearch, observedSearch: badKey });
  assert.equal(rKey.status, "fail");
  assert.ok(rKey.failures[0].problems.includes("keys/order"));

  // 4. Corrupted score
  const badScore = goodObserved(); badScore.hits[0].score += 0.5;
  const rScore = await runFaultInjection({ search: baseSearch, observedSearch: badScore });
  assert.equal(rScore.status, "fail");
  assert.ok(rScore.failures[0].problems.includes("score"));

  // 5. Corrupted aggregate sum
  const badAgg = goodObserved(); badAgg.aggregates[0].sum = { signed: 999 };
  const rAgg = await runFaultInjection({ search: baseSearch, observedSearch: badAgg });
  assert.equal(rAgg.status, "fail");
  assert.ok(rAgg.failures[0].problems.includes("aggregate"));

  // 6. Corrupted projection value
  const badProj = goodObserved(); badProj.hits[0].values = [{ signed: 777 }];
  const rProj = await runFaultInjection({ search: baseSearch, observedSearch: badProj });
  assert.equal(rProj.status, "fail");
  assert.ok(rProj.failures[0].problems.includes("projection"));

  // 7 & 8. ANN low recall + silent exact fallback (ann_segments === 0)
  const annSearch = {
    query: { match_all: {} },
    kinds: ["A"],
    limit: 2,
    window: {
      size: 2,
      fusion: { rrf: 60 },
      branches: [{
        size: 2,
        source: { vector: { field: "dense", scoring: { nearest: { dense: [1, 0] } } } },
        navigation: { mode: "ann", ef_search: 8 },
      }],
    },
  };
  const annExp = oracle.search(annSearch);
  const badRecall = {
    count: annExp.count,
    cut: 3,
    hits: [
      { kind: [65], key: keyBytes(2), score: annExp.annScores[0] },
      { kind: [65], key: keyBytes(1), score: annExp.annScores[1] },
    ],
    window: { candidates: 2, ann_segments: 1, exact_segments: 0, fallback_segments: 0 },
    aggregates: [],
  };
  const rRecall = await runFaultInjection({ search: annSearch, observedSearch: badRecall });
  assert.equal(rRecall.status, "fail");
  assert.ok(rRecall.failures[0].problems.includes("ANN recall"));

  const silentFallback = {
    count: annExp.count,
    cut: 3,
    hits: [
      { kind: [65], key: keyBytes(0), score: annExp.annScores[0] },
      { kind: [65], key: keyBytes(1), score: annExp.annScores[1] },
    ],
    window: { candidates: 2, ann_segments: 0, exact_segments: 1, fallback_segments: 1 },
    aggregates: [],
  };
  const rFallback = await runFaultInjection({ search: annSearch, observedSearch: silentFallback });
  assert.equal(rFallback.status, "fail");
  assert.ok(rFallback.failures[0].problems.includes("ANN silent exact fallback"));
});
