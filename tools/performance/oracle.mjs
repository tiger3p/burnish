// Independent scan oracle. Product/Core search code is never called here.
import { createReadStream } from "node:fs";
import { createHash } from "node:crypto";
import { readFile, writeFile, open } from "node:fs/promises";
import { createInterface } from "node:readline";
import { keyId } from "./workload.mjs";
import { LexicalCorpus } from "./lexical-oracle.mjs";
import { prepareScorer } from "./vectors.mjs";
const VERSION_KEYS = new Set(["version", "resolved_version", "cut", "minimum_cut", "sequence", "view"]);
export function parseOracleJson(line) {
  return JSON.parse(line, (key, value, context) => {
    if (
      typeof value === "number" &&
      VERSION_KEYS.has(key) &&
      context?.source &&
      /^\d+$/.test(context.source) &&
      !Number.isSafeInteger(value)
    ) {
      return BigInt(context.source);
    }
    return value;
  });
}
export function stringifyOracleJson(obj, space) {
  return JSON.stringify(obj, (_, v) => (typeof v === "bigint" ? v.toString() : v), space);
}
function toVersionBigInt(v) {
  if (typeof v === "bigint") return v;
  if (typeof v === "number" && Number.isSafeInteger(v)) return BigInt(v);
  return null;
}
function cmpVersion(a, b) {
  const ba = a == null ? 0n : BigInt(a), bb = b == null ? 0n : BigInt(b);
  return ba < bb ? -1 : ba > bb ? 1 : 0;
}
export async function* rows(path) {
  const input = createReadStream(path);
  const lines = createInterface({ input, crlfDelay: Infinity });
  try {
    for await (const line of lines) if (line.trim()) yield parseOracleJson(line);
  } finally {
    lines.close();
    input.destroy();
  }
}
// Payloads stay in frozen input files. Only version/location descriptors are
// sorted; replay reads one bounded record instead of retaining all mutations.
async function* indexedRows(path, limit) {
  const input = createReadStream(path);
  let pending = Buffer.alloc(0),
    offset = 0;
  try {
    for await (const chunk of input) {
      pending = Buffer.concat([pending, chunk]);
      let end;
      while ((end = pending.indexOf(10)) !== -1) {
        if (end > limit) throw Error("OracleInputLineTooLarge");
        const line = pending.subarray(0, end);
        if (line.toString().trim())
          yield {
            input: JSON.parse(line.toString()),
            location: { path, offset, length: end },
          };
        offset += end + 1;
        pending = pending.subarray(end + 1);
      }
      if (pending.length > limit) throw Error("OracleInputLineTooLarge");
    }
    if (pending.toString().trim())
      yield {
        input: JSON.parse(pending.toString()),
        location: { path, offset, length: pending.length },
      };
  } finally {
    input.destroy();
  }
}
async function readMutation(files, location) {
  let f = files.get(location.path);
  if (!f) {
    f = await open(location.path, "r");
    files.set(location.path, f);
  }
  const buffer = Buffer.alloc(location.length);
  let used = 0;
  while (used < buffer.length) {
    const { bytesRead } = await f.read(
      buffer,
      used,
      buffer.length - used,
      location.offset + used,
    );
    if (!bytesRead) throw Error("FrozenOracleInputTruncated");
    used += bytesRead;
  }
  return JSON.parse(buffer.toString()).mutation;
}
const bytes = (v) =>
  typeof v === "string" ? [...Buffer.from(v)] : (v?.$bytes ?? v);
const scalar = (v) => (v === null ? null : Object.values(v)[0]);
export class Oracle {
  constructor() {
    this.entities = new Map();
    this.cut = 0;
    this.identities = new Map();
    this.reverse = null;
  }
  apply(mutation, version) {
    const id = keyId(mutation.key.kind, bytes(mutation.key.key));
    const identity = JSON.stringify([
      mutation.identity_scope ?? "client",
      mutation.identity,
    ]);
    if (this.identities.has(identity)) {
      if (this.identities.get(identity) !== version)
        throw Error("ConflictingMutationReceipt");
      return;
    }
    this.identities.set(identity, version);
    if (cmpVersion(version, this.cut) < 0) throw Error("Nonmonotonic mutation ledger");
    this.cut = version;
    this.reverse = null;
    if (mutation.operation === "delete") {
      this.entities.delete(id);
      return;
    }
    let doc = this.entities.get(id);
    if (mutation.operation === "put")
      doc = {
        id,
        kind: mutation.key.kind,
        key: bytes(mutation.key.key),
        fields: { ...mutation.body.fields },
        references: mutation.body.references ?? {},
      };
    else {
      if (!doc) throw Error("Applied PATCH without source");
      doc.fields = { ...doc.fields, ...mutation.body.fields };
      for (const e of mutation.body.reference_edits ?? []) {
        const target = keyId(e.target.kind, bytes(e.target.key)),
          entries = doc.references[e.field] ?? [];
        doc.references[e.field] = entries.filter(
          (x) => keyId(x.kind, bytes(x.key)) !== target,
        );
        if (e.present) doc.references[e.field].push(e.target);
      }
    }
    this.entities.set(id, doc);
  }
  binding(doc, plan, b) {
    if (b.field !== undefined)
      return doc.fields[plan.fields[b.field].name] ?? null;
    throw Error("OracleBindingUnsupported");
  }
  values(doc, plan = {}) {
    const predicates = [];
    for (const p of plan.predicates ?? []) {
      let result;
      if (p.compare) {
        const c = p.compare,
          a = this.binding(doc, plan, c.left),
          b = scalar(c.right);
        result =
          a !== null &&
          {
            eq: () => a === b,
            ne: () => a !== b,
            lt: () => a < b,
            le: () => a <= b,
            gt: () => a > b,
            ge: () => a >= b,
          }[c.op]();
      } else if (p.exists) result = this.binding(doc, plan, p.exists) !== null;
      else if (p.conjunction)
        result =
          predicates[p.conjunction.left] && predicates[p.conjunction.right];
      else if (p.disjunction)
        result =
          predicates[p.disjunction.left] || predicates[p.disjunction.right];
      else if (p.not !== undefined) result = !predicates[p.not];
      else throw Error("OraclePredicateUnsupported");
      predicates.push(result);
    }
    return predicates.at(-1) ?? true;
  }
  relation(doc, plan = {}, memo = new Map(), stageQueries = null) {
    if (plan.root === undefined || plan.root === null) return true;
    stageQueries ??= new Map((plan.stages ?? []).filter(s => s.query).map(s => [s, new LexicalCorpus([...this.entities.values()]).prepare({ plan: s.query })]));
    const targets = (source, stage) => {
      let candidates;
      if ((stage.direction ?? "outgoing") === "outgoing")
        candidates = (source.references[stage.field] ?? [])
          .map((t) => this.entities.get(keyId(t.kind, bytes(t.key))))
          .filter(Boolean);
      else {
        if (this.reverse === null) {
          this.reverse = new Map();
          for (const entity of this.entities.values())
            for (const [field, targets] of Object.entries(entity.references))
              for (const target of targets) {
                const id = field + ":" + keyId(target.kind, bytes(target.key));
                const list = this.reverse.get(id) ?? [];
                list.push(entity);
                this.reverse.set(id, list);
              }
        }
        candidates = this.reverse.get(stage.field + ":" + source.id) ?? [];
      }
      return candidates.filter(
        (t) => t.kind === stage.target_kind && this.values(t, stage.values) && (!stageQueries.has(stage) || stageQueries.get(stage).matches(t)),
      );
    };
    const evaluate = (index, current) => {
      let entries = memo.get(index);
      if (!entries) memo.set(index, entries = new Map());
      if (entries.has(current.id)) return entries.get(current.id);
      const result = uncached(index, current);
      entries.set(current.id, result);
      return result;
    };
    const uncached = (index, current) => {
      const c = plan.conditions[index];
      if (c.exists) {
        const s = plan.stages[c.exists.stage];
        return targets(current, s).some(
          (t) =>
            c.exists.where === undefined ||
            c.exists.where === null ||
            evaluate(c.exists.where, t),
        );
      }
      if (c.conjunction)
        return (
          evaluate(c.conjunction.left, current) &&
          evaluate(c.conjunction.right, current)
        );
      if (c.disjunction)
        return (
          evaluate(c.disjunction.left, current) ||
          evaluate(c.disjunction.right, current)
        );
      if (c.not !== undefined) return !evaluate(c.not, current);
      if (c.all) return true;
      throw Error("OracleRelationUnsupported");
    };
    return evaluate(plan.root, doc);
  }
  search(search) {
    const all = [...this.entities.values()],
      tie = (a, b) =>
        Buffer.compare(Buffer.from(a.kind), Buffer.from(b.kind)) ||
        Buffer.compare(Buffer.from(a.key), Buffer.from(b.key));
    const corpus = new LexicalCorpus(all);
    const lexical = query => corpus.prepare(query);
    const stageQueries = new Map((search.relations?.stages ?? []).filter(s => s.query).map(s => [s, lexical({ plan: s.query })]));
    const relationMemo = new Map(); // One plan and immutable oracle image per search.
    const source = lexical(search.query),
      plan = search.analytics ?? {};
    let candidates = all.filter(
      (d) =>
        (!search.kinds || search.kinds.includes(d.kind)) &&
        source.matches(d) &&
        this.values(d, plan) &&
        this.relation(d, search.relations, relationMemo, stageQueries),
    );
    let score = source.score;
    if (search.vector) {
      score = prepareScorer(all, search.vector);
      candidates = candidates.filter((d) => score(d) !== null);
    }
    const aggregatePopulation = candidates;
    const count = candidates.length,
      eligible = new Set(candidates.map((d) => d.id));
    let approximate = false,
      annScores = null;
    if (search.window) {
      const w = search.window,
        sums = new Map();
      if (w.fusion.rrf === undefined) throw Error("OracleWindowUnsupported");
      for (const branch of w.branches) {
        const l = branch.source.lexical
          ? lexical({ plan: branch.source.lexical })
          : null;
        const value = l ? l.score : prepareScorer(all, branch.source.vector);
        const ranked = candidates
          .filter((d) => (l ? l.matches(d) : value(d) !== null))
          .map((d) => ({ d, score: value(d) }))
          .sort((a, b) => b.score - a.score || tie(a.d, b.d))
          .slice(0, branch.size);
        ranked.forEach(({ d }, i) =>
          sums.set(
            d.id,
            (sums.get(d.id) ?? 0) +
              (branch.weight ?? 1) / (w.fusion.rrf + i + 1),
          ),
        );
        approximate ||= branch.navigation?.mode === "ann";
      }
      if (
        approximate &&
        (w.branches.length !== 1 || w.branches[0].source.vector === undefined)
      )
        throw Error("OracleApproximateFusionRequiresBranchCapture");
      score = (d) => Math.fround(sums.get(d.id));
      candidates = candidates
        .filter((d) => sums.has(d.id))
        .sort((a, b) => score(b) - score(a) || tie(a, b))
        .slice(0, w.size);
      if (approximate)
        annScores = Array.from(
          { length: Math.min(search.limit, candidates.length) },
          (_, i) =>
            Math.fround((w.branches[0].weight ?? 1) / (w.fusion.rrf + i + 1)),
        );
    }
    for (const stage of search.window?.rerank ?? []) {
      if (
        stage.name !== "fixture-price" ||
        stage.version !== 1 ||
        stage.features.length !== 3 ||
        stage.features[0].value?.field !== 0 ||
        stage.features[1].stored !== "title" ||
        stage.features[2].vector !== "dense" ||
        plan.fields?.[0]?.name !== "price"
      )
        throw Error("OracleModelUnsupported");
      const values = new Map(
        candidates.map((d) => [
          d.id,
          Math.fround(
            Math.fround(score(d) + Math.fround(d.fields.price / 100000)) +
              d.fields.dense[0],
          ),
        ]),
      );
      score = (d) => values.get(d.id);
      candidates.sort((a, b) => score(b) - score(a) || tie(a, b));
      candidates = candidates.slice(0, stage.keep);
    }
    candidates.sort((a, b) => {
      for (const order of plan.order ?? []) {
        const av = order.key.value
            ? this.binding(a, plan, order.key.value)
            : score(a),
          bv = order.key.value
            ? this.binding(b, plan, order.key.value)
            : score(b);
        if (av !== bv) return (av < bv ? -1 : 1) * (order.desc ? -1 : 1);
      }
      if (!plan.order?.length) {
        const difference = score(b) - score(a);
        if (difference) return difference;
      }
      return tie(a, b);
    });
    return {
      count,
      hits: candidates
        .slice(0, search.limit)
        .map((d) => ({
          id: d.id,
          score: score(d),
          values: (plan.projection ?? []).map((p) => this.binding(d, plan, p)),
        })),
      approximate,
      eligible,
      annScores,
      aggregates: (plan.aggregates ?? []).map((g) => {
        const values = aggregatePopulation
          .map((d) => this.binding(d, plan, g.binding))
          .filter((x) => x !== null);
        return {
          documents: aggregatePopulation.length,
          missing: aggregatePopulation.length - values.length,
          count: values.length,
          sum: values.reduce((a, b) => a + b, 0),
        };
      }),
    };
  }
}
// Only an explicit no-effect outcome can be omitted from E replay. A resource
// error code alone says nothing about whether the source accepted the command.
export function mutationVersion(sample) {
  if (sample.resolution === "applied" || sample.success) {
    const v = toVersionBigInt(sample.version);
    if (v === null || v <= 0n)
      throw Error("UnresolvedMutationLedger");
    return sample.version;
  }
  if (sample.status === "not_accepted" || sample.status === "rejected" || sample.resolution === "rejected")
    return null;
  // Load.submit records ArrivalExpired before invoking the SDK. This is an
  // omitted arrival, with an explicit zero submission timestamp, not an
  // uncertain server mutation. Missing/contradictory evidence stays unresolved.
  if (sample.failure === "ArrivalExpired" && sample.submitted_ns === 0 &&
      sample.outcome_unknown === false && sample.resolution === "none" &&
      sample.status === null)
    return null;
  throw Error("UnresolvedMutationLedger");
}
export async function verify(directory, manifest) {
  if (!["single", "set"].includes(manifest.seed_mode))
    throw Error("MissingSeedSemantics");
  if (
    !Number.isSafeInteger(manifest.input_line_bytes) ||
    manifest.input_line_bytes <= 0
  )
    throw Error("MissingOracleInputBudget");
  const beforeUsage = process.resourceUsage(),
    seedSamples = [],
    onlineSamples = new Map(),
    barriers = [];
  let sampleIndex = 0;
  for await (const row of rows(directory + "/samples.jsonl")) {
    const s = {
      success: row.success,
      version: row.resolved_version ?? row.version,
      resolution: row.resolution,
      status: row.status,
      failure: row.failure,
      submitted_ns: row.submitted_ns,
      outcome_unknown: row.outcome_unknown,
      oracle_selected: row.oracle_selected,
      cut: row.cut,
    };
    if (row.kind === "seed") seedSamples.push({ s, i: sampleIndex });
    else if (row.kind === "scenario")
      onlineSamples.set(row.ordinal, { s, i: sampleIndex });
    else if (row.kind === "barrier")
      barriers.push({
        sample: sampleIndex,
        family: row.ordinal === 0 ? "initial-view" : "final-view",
        cut: row.cut,
        count_only: true,
        observed: row.success
          ? { search: { count: row.count, hits: [] } }
          : { failure: { code: row.code } },
      });
    sampleIndex++;
  }
  const mutations = [],
    queries = [...barriers];
  let initial = 0,
    online = 0;
  for await (const { input, location } of indexedRows(
    manifest.seed_input,
    manifest.input_line_bytes,
  )) {
    const sample = seedSamples[initial++];
    if (
      !sample ||
      (!sample.s.success && sample.s.resolution !== "applied") ||
      sample.s.version === null
    )
      throw Error("UnresolvedSeedLedger");
    mutations.push({
      version: sample.s.version,
      location,
      ingest_ordinal: manifest.seed_mode === "set" ? initial - 1 : null,
    });
  }
  for await (const { input, location } of indexedRows(
    manifest.load_input,
    manifest.input_line_bytes,
  )) {
    const sample = onlineSamples.get(online++);
    if (!sample) continue;
    if (input.mutation) {
      const version = mutationVersion(sample.s);
      if (version !== null) mutations.push({ version, location });
    } else if (sample.s.oracle_selected)
      queries.push({
        sample: sample.i,
        search: input.search,
        family: input.family,
        cut: sample.s.cut,
      });
  }
  const pageChecks = [];
  if (manifest.page_probe_enabled) {
    const cases = new Map();
    for await (const event of rows(directory + "/samples.jsonl.pages")) {
      event.step = Buffer.from(event.step).toString();
      const c = cases.get(event.case) ?? new Map();
      if (c.has(event.step)) throw Error("DuplicatePageProbeStep");
      c.set(event.step, event);
      cases.set(event.case, c);
      if (event.step === "mutation") {
        const m = event.mutation,
          applied = event.value.mutation?.applied;
        if (!applied) throw Error("UnresolvedPageProbeMutation");
        mutations.push({
          version: applied.version.sequence,
          input: {
            ...m,
            key: { kind: Buffer.from(m.key.kind).toString(), key: m.key.key },
            identity: Buffer.from(m.identity).toString(),
          },
        });
      }
    }
    for (const [index, query] of manifest.page_cases.entries()) {
      const c = cases.get(index);
      if (
        !c ||
        ["first", "mutation", "fresh", "next", "replay", "close", "stale"].some(
          (step) => !c.has(step),
        )
      )
        throw Error("IncompletePageProbe");
      const first = c.get("first").value.search,
        next = c.get("next").value.search,
        replay = c.get("replay").value.search;
      pageChecks.push({
        case: index,
        complete:
          !!first &&
          !!next &&
          !!replay &&
          first.cut === next.cut &&
          first.view === next.view &&
          next.page?.sequence === 2 &&
          stringifyOracleJson(next) === stringifyOracleJson(replay) &&
          "page_closed" in c.get("close").value &&
          c.get("stale").value.failure?.code === "stale_page",
      });
      for (const step of ["first", "fresh", "next", "replay"]) {
        const result = c.get(step).value.search;
        queries.push({
          sample: "page:" + index + ":" + step,
          search: query,
          family: "page/" + index + "/" + step,
          cut: result?.cut ?? 0,
          observed: c.get(step).value,
          offset: step === "next" || step === "replay" ? query.limit : 0,
        });
      }
    }
  }
  mutations.sort((a, b) => cmpVersion(a.version, b.version));
  queries.sort((a, b) => cmpVersion(a.cut, b.cut));
  const captures = new Map();
  for await (const row of rows(`${directory}/samples.jsonl.results`))
    captures.set(row.sample, row.value);
  const oracle = new Oracle(),
    failures = [],
    coverage = {},
    quality = [];
  let applied = 0,
    verified = 0;
  const inputFiles = new Map();
  try {
    for (const q of queries) {
      while (
        applied < mutations.length &&
        cmpVersion(mutations[applied].version, q.cut) <= 0
      ) {
        const m = mutations[applied++];
        const input = m.input ?? (await readMutation(inputFiles, m.location));
        if (m.ingest_ordinal !== null && m.ingest_ordinal !== undefined) {
          input.identity_scope = "ingest";
          input.identity = String(m.ingest_ordinal);
        }
        oracle.apply(input, m.version);
        m.input = null;
      }
      coverage[q.family] = (coverage[q.family] ?? 0) + 1;
      const observed = (q.observed ?? captures.get(q.sample))?.search;
      if (!observed) {
        failures.push({
          sample: q.sample,
          family: q.family,
          error: captures.has(q.sample)
            ? "SelectedRequestFailed"
            : "MissingSelectedResult",
          failure: captures.get(q.sample)?.failure ?? null,
        });
        continue;
      }
      const expected = q.count_only
        ? { count: oracle.entities.size, hits: [], aggregates: [] }
        : oracle.search(
            q.offset
              ? { ...q.search, limit: q.search.limit + q.offset }
              : q.search,
          );
      if (q.offset) expected.hits = expected.hits.slice(q.offset);
      const actual = observed.hits.map((h) => ({
        id: keyId(Buffer.from(h.kind).toString(), h.key),
        score: h.score,
        values: (h.values ?? []).map((v) => scalar(v)),
      }));
      const problems = [];
      if (observed.count !== expected.count) problems.push("count");
      if (
        !expected.approximate &&
        (actual.length !== expected.hits.length ||
          actual.some((h, i) => h.id !== expected.hits[i]?.id))
      )
        problems.push("keys/order");
      if (
        !expected.approximate &&
        (q.search?.analytics?.projection?.length ?? 0) > 0 &&
        actual.some((h, i) => {
          const expVals = expected.hits[i]?.values ?? [];
          return (
            h.values.length !== expVals.length ||
            expVals.some((ev, j) => h.values[j] !== ev)
          );
        })
      )
        problems.push("projection");
      if (
        actual.some(
          (h, i) =>
            Math.abs(
              h.score -
                (expected.approximate
                  ? expected.annScores[i]
                  : (expected.hits[i]?.score ?? NaN)),
            ) >
            1e-5 * Math.max(1, Math.abs(h.score)),
        )
      )
        problems.push("score");
      if (expected.approximate) {
        if (
          actual.length !== expected.hits.length ||
          new Set(actual.map((h) => h.id)).size !== actual.length ||
          actual.some((h) => !expected.eligible.has(h.id))
        )
          problems.push("ANN eligibility/duplicates/size");
        if (
          expected.eligible.size > 0 &&
          observed.window &&
          (observed.window.ann_segments ?? 0) === 0
        )
          problems.push("ANN silent exact fallback");
        const exact = new Set(expected.hits.map((h) => h.id)),
          overlap = actual.filter((h) => exact.has(h.id)).length;
        const recall = exact.size ? overlap / exact.size : null;
        quality.push({
          sample: q.sample,
          family: q.family,
          cut: q.cut,
          recall_at_k: recall,
          denominator: exact.size,
          empty_correctness: exact.size === 0,
          window: observed.window,
          distance_scores_observable: false,
        });
        if (recall !== null && recall < 0.95) problems.push("ANN recall");
      }
      expected.aggregates.forEach((g, i) => {
        const v = observed.aggregates[i];
        if (
          !v ||
          g.count !== v.count ||
          g.documents !== v.documents ||
          g.missing !== v.missing ||
          g.sum !== (scalar(v.sum) ?? 0)
        )
          problems.push("aggregate");
      });
      if (problems.length)
        failures.push({
          sample: q.sample,
          family: q.family,
          problems,
          expected,
          observed,
        });
      else verified++;
    }
  } finally {
    for (const file of inputFiles.values()) await file.close();
  }
  for (const check of pageChecks)
    if (!check.complete)
      failures.push({ page_case: check.case, error: "PageLifetimeOrReplay" });
  const result = {
    schema: 1,
    status:
      queries.length === 0 ? "incomplete" : failures.length ? "fail" : "pass",
    selected: queries.length,
    verified,
    coverage,
    quality,
    page_checks: pageChecks,
    failures,
    seed_outcomes: initial,
    seed_expected: manifest.seed_count,
    scope: "independent scan at selected E; sampled query results",
    resources: {
      cpu_user_us:
        process.resourceUsage().userCPUTime - beforeUsage.userCPUTime,
      cpu_system_us:
        process.resourceUsage().systemCPUTime - beforeUsage.systemCPUTime,
      orchestrator_lifetime_max_rss_kib: process.resourceUsage().maxRSS,
    },
    implementation: {
      files: await Promise.all(
        ["oracle.mjs", "lexical-oracle.mjs", "vectors.mjs", "workload.mjs"].map(async (name) => ({
          name,
          sha256: createHash("sha256")
            .update(await readFile(new URL(name, import.meta.url)))
            .digest("hex"),
        })),
      ),
    },
  };
  if (initial !== manifest.seed_count) result.status = "incomplete";
  await writeFile(
    `${directory}/correctness.json`,
    stringifyOracleJson(result, 2),
  );
  return result;
}
if (import.meta.url === `file://${process.argv[1]}`) {
  const result = await verify(
    process.argv[2],
    JSON.parse(await readFile(process.argv[3], "utf8")),
  );
  console.log(stringifyOracleJson(result));
  if (result.status !== "pass") process.exitCode = 1;
}
