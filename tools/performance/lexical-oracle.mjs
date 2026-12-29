// Independent whitespace-fixture semantics. No product query implementation is imported.
// Phrase/expansion matching is usable as a relation filter or under constant_score;
// their ranking formula is deliberately rejected until independently specified here.
// Stored field lengths round down to the representable norm, while average
// length uses exact corpus token totals. Above 40 each range doubles its step.
export function normLength(n) {
  if (n <= 40) return n;
  const shift = Math.floor(Math.log2(n - 24)) - 3;
  const step = 2 ** shift;
  return 24 + Math.floor((n - 24) / step) * step;
}
// Plain Levenshtein reference for the explicit transpositions=false fixture.
export function editDistance(left, right) {
  const a = [...left], b = [...right];
  let previous = b.map((_, i) => i + 1); previous.unshift(0);
  for (let i = 1; i <= a.length; i++) {
    const next = [i];
    for (let j = 1; j <= b.length; j++) next[j] = Math.min(next[j - 1] + 1, previous[j] + 1, previous[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    previous = next;
  }
  return previous[b.length];
}
export class LexicalCorpus {
  constructor(documents) { this.documents = documents; this.statistics = new Map(); }
  prepare(query) {
    const plan = query.plan ?? { nodes: [query], root: 0 }, nodes = [];
    const similarity = plan.similarity ?? {}, provider = similarity.provider;
    if (provider && (provider.name !== 'fixture-live' || provider.version !== 1))
      throw Error('OracleSimilarityUnsupported');
    const tokens = (d, field) => String(d.fields[field] ?? '').split(/\s+/).filter(Boolean);
    const unsupportedScore = () => { throw Error('OracleLexicalScoreUnsupported'); };
    const term = (t) => {
      const frequency = d => tokens(d, t.field).filter(x => x === t.value).length;
      return { matches: d => frequency(d) > 0, score: d => {
        const key = JSON.stringify([d.kind, t.field, t.value]);
        if (!this.statistics.has(key)) {
          let documents = 0, total = 0, df = 0;
          for (const row of this.documents) if (row.kind === d.kind && row.fields[t.field] !== undefined) {
            documents++; total += tokens(row, t.field).length; if (frequency(row)) df++;
          }
          this.statistics.set(key, { documents, total, df });
        }
        const { documents, total, df } = this.statistics.get(key), tf = frequency(d);
        if (provider) return Math.fround(tf + Math.fround(df / (documents + 1)));
        const k1 = similarity.k1 ?? 1.2, b = similarity.b ?? .75;
        return Math.log(1 + (documents - df + .5) / (df + .5)) * tf * (k1 + 1) /
          (tf + k1 * (1 - b + b * normLength(tokens(d, t.field).length) / (total / documents)));
      } };
    };
    for (const n of plan.nodes) {
      const child = i => { if (!Number.isInteger(i) || i < 0 || i >= nodes.length) throw Error('OracleLexicalGraphInvalid'); return nodes[i]; };
      let result;
      if (n.term) result = term(n.term);
      else if (n.match_all !== undefined) result = { matches: () => true, score: () => 1 };
      else if (n.match_none !== undefined) result = { matches: () => false, score: () => 0 };
      else if (n.phrase) {
        const p = n.phrase;
        if ((p.slop ?? 0) !== 0 || !p.terms.length) throw Error('OraclePhraseUnsupported');
        const positions = p.positions?.length ? p.positions : p.terms.map((_, i) => i);
        if (positions.length !== p.terms.length) throw Error('OraclePhraseUnsupported');
        result = { matches: d => {
          const words = tokens(d, p.field);
          return words.some((_, start) => p.terms.every((t, i) => words[start + positions[i] - positions[0]] === t));
        }, score: unsupportedScore };
      } else if (n.expansion) {
        const e = n.expansion;
        if (!['prefix', 'fuzzy'].includes(e.kind) || (e.rewrite ?? 'constant_score') !== 'constant_score' || e.ascii_case_insensitive || e.json_path || (e.kind === 'fuzzy' && (e.transpositions !== false || (e.prefix_length ?? 0) !== 0)))
          throw Error('OracleExpansionUnsupported');
        const dictionaries = new Map();
        for (const d of this.documents) {
          const terms = dictionaries.get(d.kind) ?? new Set();
          for (const t of tokens(d, e.field)) terms.add(t);
          dictionaries.set(d.kind, terms);
        }
        for (const [kind, terms] of dictionaries) dictionaries.set(kind, new Set([...terms].filter(t => e.kind === 'prefix' ? t.startsWith(e.text) : editDistance(t, e.text) <= (e.max_edits ?? 2))));
        result = { matches: d => {
          const terms = dictionaries.get(d.kind) ?? new Set();
          if (terms.size > e.limit) throw Error('OracleExpansionLimitExceeded');
          return tokens(d, e.field).some(t => terms.has(t));
        }, score: () => 1 };
      } else if (n.boolean) {
        const b = n.boolean, must = (b.must ?? []).map(child), should = (b.should ?? []).map(child), not = (b.must_not ?? []).map(child);
        const minimum = b.minimum_should_match ?? (must.length ? 0 : 1);
        result = { matches: d => must.every(x => x.matches(d)) && !not.some(x => x.matches(d)) && should.filter(x => x.matches(d)).length >= minimum,
          score: d => [...must, ...should].reduce((sum, x) => sum + (x.matches(d) ? x.score(d) : 0), 0) };
      } else if (n.constant_score !== undefined) {
        const x = child(n.constant_score); result = { matches: x.matches, score: () => 1 };
      } else if (n.boost) {
        const x = child(n.boost.input); result = { matches: x.matches, score: d => x.score(d) * n.boost.factor };
      } else throw Error('OracleQueryUnsupported');
      nodes.push(result);
    }
    if (!nodes[plan.root]) throw Error('OracleLexicalGraphInvalid');
    return nodes[plan.root];
  }
}
