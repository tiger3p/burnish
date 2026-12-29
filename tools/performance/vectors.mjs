// Reproducible vectors and independent scalar scoring. No native search calls.
const mask = (1n << 64n) - 1n;
function mix(x) {
  let z = (x + 0x9e3779b97f4a7c15n) & mask;
  z = ((z ^ (z >> 30n)) * 0xbf58476d1ce4e5b9n) & mask;
  z = ((z ^ (z >> 27n)) * 0x94d049bb133111ebn) & mask;
  return z ^ (z >> 31n);
}
export function dense(g, d = 128) {
  const values = Array.from(
    { length: d },
    (_, j) =>
      Number((mix(0x6a09e667f3bcc909n ^ BigInt(g * d + j)) >> 48n) - 32768n) /
      32768,
  );
  const norm = Math.sqrt(values.reduce((s, v) => s + v * v, 0));
  return values.map((v, j) => Math.fround(norm ? v / norm : +(j === 0)));
}
export function sparse(g) {
  const entries = Array.from({ length: 16 }, (_, j) => [
    (g * 7 + j * 37) % 1024,
    Math.fround(1 + ((g + j) % 7) / 8),
  ]).sort((a, b) => a[0] - b[0]);
  return {
    indices: entries.map((x) => x[0]),
    values: entries.map((x) => x[1]),
  };
}
export const multi = (g) => [dense(g, 8), dense(g + 100000, 8)];
export function vectorFields(g, extended = false) {
  return {
    dense: dense(g),
    ...(extended ? { sparse: sparse(g), multi: multi(g) } : {}),
  };
}
export function vectorDefinitions(extended = false) {
  return [
    {
      name: "dense",
      type: "vector",
      dimensions: 128,
      metric: "cosine",
      vector_index: { algorithm: "hnsw" },
    },
    ...(extended
      ? [
          {
            name: "sparse",
            type: "vector",
            vector_kind: "sparse",
            sparse_modifier: "idf",
            metric: "dot",
          },
          {
            name: "multi",
            type: "vector",
            vector_kind: "multi_dense",
            dimensions: 8,
            metric: "dot",
            vector_index: { algorithm: "flat" },
          },
        ]
      : []),
  ];
}
export function vectorQuery(family, q) {
  const exact = {
    field: "dense",
    scoring: { nearest: { dense: dense(100000 + q) } },
  };
  if (family === "sparse")
    return {
      field: "sparse",
      scoring: { nearest: { sparse: sparse(100000 + q) } },
    };
  if (family === "multi")
    return {
      field: "multi",
      scoring: {
        nearest: { multi_dense: { values: multi(100000 + q).flat(), rows: 2 } },
      },
    };
  return exact;
}
export function prepareScorer(entities, query) {
  const reference = query.scoring.nearest;
  if (!reference) throw Error("OracleVectorScoringUnsupported");
  if (reference.sparse) {
    const groups = new Map();
    for (const doc of entities) {
      const v = doc.fields[query.field];
      if (!v) continue;
      const group = groups.get(doc.kind) ?? { N: 0, df: new Map() };
      group.N++;
      for (const index of v.indices)
        group.df.set(index, (group.df.get(index) ?? 0) + 1);
      groups.set(doc.kind, group);
    }
    return (doc) => {
      const v = doc.fields[query.field];
      if (!v) return null;
      const g = groups.get(doc.kind);
      let score = 0;
      for (let j = 0; j < reference.sparse.indices.length; j++) {
        const index = reference.sparse.indices[j],
          at = v.indices.indexOf(index);
        if (at < 0) continue;
        const df = g.df.get(index) ?? 0;
        const idf = Math.fround(
          Math.log(Math.fround(Math.fround((g.N - df + 0.5) / (df + 0.5)) + 1)),
        );
        score += Math.fround(reference.sparse.values[j] * idf) * v.values[at];
      }
      return Math.fround(score);
    };
  }
  if (reference.multi_dense) {
    const m = reference.multi_dense,
      dim = m.values.length / m.rows;
    return (doc) => {
      const vectors = doc.fields[query.field];
      if (!vectors) return null;
      let sum = 0;
      for (let j = 0; j < m.rows; j++)
        sum += Math.max(
          ...vectors.map((v) =>
            v.reduce((n, x, k) => n + x * m.values[j * dim + k], 0),
          ),
        );
      return Math.fround(sum);
    };
  }
  if (reference.dense) {
    const q = reference.dense,
      qn = Math.sqrt(q.reduce((n, x) => n + x * x, 0));
    return (doc) => {
      const v = doc.fields[query.field];
      if (!v) return null;
      const dot = v.reduce((n, x, j) => n + x * q[j], 0),
        vn = Math.sqrt(v.reduce((n, x) => n + x * x, 0));
      return Math.fround((1 + Math.max(-1, Math.min(1, dot / (qn * vn)))) / 2);
    };
  }
  throw Error("OracleVectorKindUnsupported");
}
