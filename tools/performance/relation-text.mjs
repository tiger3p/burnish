// Orthogonal text predicates over a frozen relation topology; no server code is reused.
import { mkdir, readFile, writeFile, open } from 'node:fs/promises';
import { resolve } from 'node:path';
import { rows } from './oracle.mjs';
import { relationQuery } from './relation-comparison.mjs';
const term = value => ({ term: { field: 'body', value } });
export function textPredicate(shape, ordinal = 0) {
  const bucket = `group${ordinal % 8}`;
  if (shape === 'term') return term(bucket);
  if (shape === 'prefix') return { plan: { nodes: [{ expansion: { field: 'body', kind: 'prefix', text: 'group', limit: 8 } }], root: 0 } };
  if (shape === 'common') return term('common');
  if (shape === 'phrase') return { plan: { nodes: [{ phrase: { field: 'body', terms: ['fresh', bucket] } }, { constant_score: 0 }], root: 1 } };
  return { plan: { nodes: [term('common'), term(bucket), term('blocked'),
    { boolean: shape === 'or' ? { should: [1, 2] } : { must: [0, 1], must_not: [2] } },
    { constant_score: 3 }], root: 4 } };
}
export async function generateText(baseFile, directory, samples = 20) {
  if (!Number.isSafeInteger(samples) || samples < 1) throw Error('Invalid samples');
  directory = resolve(directory); await mkdir(directory, { recursive: false });
  const base = JSON.parse(await readFile(baseFile, 'utf8'));
  const seedPath = resolve(directory, 'seed.jsonl'), seed = await open(seedPath, 'wx');
  try {
    for await (const row of rows(base.seed_input)) {
      const m = row.mutation, n = Number(Buffer.from(m.key.key.$bytes ?? m.key.key).readBigUInt64BE());
      // Independent of category/fanout: a deterministic key hash creates text groups.
      const h = Math.imul(n ^ 0x9e3779b9, 0x85ebca6b) >>> 0, g = (h >>> 16) % 8;
      m.body.fields.body += ` common ${h % 3 ? 'fresh' : 'stored'} group${g} ${h % 5 ? 'allowed' : 'blocked'}`;
      await seed.write(JSON.stringify(row) + '\n');
    }
  } finally { await seed.close(); }
  const load = [], families = {};
  for (let r = 0; r < samples; r++) for (let hops = 1; hops <= 10; hops++) {
    const cases = ['relation', 'root', 'middle', 'end'];
    if ([1, 3, 6, 10].includes(hops)) cases.push('all', 'phrase', 'boolean', 'or', 'negative', 'prefix', 'branch_and', 'branch_or', 'root_boolean');
    for (const shape of cases) {
      const row = relationQuery(hops, r), search = row.search;
      row.family = `h${String(hops).padStart(2, '0')}_${shape}`;
      search.analytics.predicates[0].compare = { left: { field: 0 }, op: 'lt', right: { signed: 100 } };
      const stages = search.relations.stages;
      if (shape === 'root' || shape === 'all') search.query = textPredicate('term', r);
      if (shape === 'root_boolean') { search.query = textPredicate('boolean', r); search.analytics.order = []; }
      if (shape === 'middle' || shape === 'all') stages[Math.floor((hops - 1) / 2)].query = textPredicate('term', r);
      if (shape === 'end' || shape === 'all') stages.at(-1).query = textPredicate('term', r);
      if (['phrase', 'boolean', 'or', 'negative', 'prefix'].includes(shape)) stages.at(-1).query = textPredicate(shape === 'negative' ? 'common' : shape, r);
      if (shape === 'negative') { search.relations.conditions.push({ not: search.relations.root }); search.relations.root++; }
      if (shape.startsWith('branch_')) {
        const index = stages.length;
        stages.push({ field: 'to_a', direction: 'incoming', target_kind: 'B', query: textPredicate('term', r + 1) });
        const conditions = search.relations.conditions, previous = search.relations.root, branch = conditions.length;
        conditions.push({ exists: { stage: index } });
        conditions.push({ [shape === 'branch_and' ? 'conjunction' : 'disjunction']: { left: previous, right: branch } });
        search.relations.root = conditions.length - 1;
      }
      for (const stage of stages) if (stage.query) stage.query = stage.query.plan ?? { nodes: [stage.query], root: 0 };
      load.push(row); families[row.family] = (families[row.family] ?? 0) + 1;
    }
    if (hops === 1) {
      const row = { family: 'text_only', search: { query: textPredicate('term', r), kinds: ['A'], limit: 10, mode: { nrt: {} } } };
      load.push(row); families.text_only = (families.text_only ?? 0) + 1;
    }
  }
  const loadPath = resolve(directory, 'load.jsonl');
  await writeFile(loadPath, load.map(JSON.stringify).join('\n') + '\n');
  await writeFile(resolve(directory, 'scenario.json'), JSON.stringify({ ...base, profile: 'relation-text', seed_input: seedPath,
    load_input: loadPath, requests: load.length, families, page_probe_enabled: false }, null, 2));
  return { requests: load.length, families: Object.keys(families).length };
}


// Supplemental semantic probes share the exact frozen text seed. They are not
// percentile workloads: distributed execution, updates and page lifetime have
// distinct success conditions and separate output scenarios.
export async function generateChecks(baseFile, directory) {
  directory = resolve(directory); await mkdir(directory, { recursive: false });
  const base = JSON.parse(await readFile(baseFile, 'utf8'));
  const queries = [];
  for await (const row of rows(base.load_input)) queries.push(row);
  const query = name => structuredClone(queries.find(r => r.family === name));
  const write = async (name, load, extra = {}) => {
    const dir = resolve(directory, name); await mkdir(dir);
    const loadPath = resolve(dir, 'load.jsonl'), families = {};
    for (const row of load) families[row.family] = (families[row.family] ?? 0) + 1;
    await writeFile(loadPath, load.map(JSON.stringify).join('\n') + '\n');
    await writeFile(resolve(dir, 'scenario.json'), JSON.stringify({ ...base, ...extra, requests: load.length, load_input: loadPath, families }, null, 2));
  };
  await write('cluster', ['text_only', 'h01_end', 'h03_phrase', 'h03_branch_or', 'h06_all', 'h10_end'].map(query));
  const fuzzy = [1, 3, 6, 10].map(h => {
    const row = query(`h${String(h).padStart(2, '0')}_end`); row.family = `h${h}_fuzzy`;
    row.search.relations.stages.at(-1).query = { nodes: [{ expansion: { field: 'body', kind: 'fuzzy', text: 'grouq0', max_edits: 1, transpositions: false, limit: 8 } }], root: 0 };
    return row;
  });
  const page_cases = ['h01_end', 'h03_branch_or'].map(name => { const q = query(name).search; q.limit = 2; return q; });
  await write('extra', fuzzy, { page_cases });
  const zero = new Map();
  for await (const row of rows(base.seed_input)) {
    const m = row.mutation;
    if (Buffer.from(m.key.key.$bytes ?? m.key.key).readBigUInt64BE() === 0n) zero.set(m.key.kind, m);
    if (zero.size === 3) break;
  }
  const updates = [];
  for (let i = 0; i < 3; i++) {
    const replacement = structuredClone(zero.get('B'));
    replacement.identity = `text-replace-${i}`; replacement.body.fields.body += ' changed';
    updates.push({ family: 'text_replace', mutation: replacement });
    updates.push({ family: 'value_patch', mutation: { operation: 'patch', identity: `value-${i}`, key: zero.get('A').key, body: { fields: { price: 11 + i } } } });
    updates.push({ family: 'relation_patch', mutation: { operation: 'patch', identity: `edge-${i}`, key: zero.get('B').key,
      body: { reference_edits: [{ field: 'to_a', target: { kind: 'A', key: { $bytes: [0, 0, 0, 0, 0, 0, 0, 0] } }, present: i % 2 === 0 }] } } });
    updates.push(...['h01_end', 'h03_middle', 'h03_all', 'h03_phrase', 'h03_branch_or', 'h03_root_boolean', 'text_only'].map(query));
  }
  await write('updates', updates);
  return { cluster: 6, extra: 4, updates: 30, page_cases: 2 };
}

if (import.meta.url === `file://${process.argv[1]}`) console.log(await (process.argv[4] === "checks" ? generateChecks(process.argv[2], process.argv[3]) : generateText(process.argv[2], process.argv[3], Number(process.argv[4] ?? 20))));
