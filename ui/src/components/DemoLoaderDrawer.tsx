import React, { useState } from 'react';
import { Sparkles, CheckCircle2, Database, Layers, ArrowRight } from 'lucide-react';
import { ApiError, apiRequest } from '../api/client';
import type { BulkResult, CollectionInfo } from '../api/types';
import { Drawer } from './Drawer';

interface DemoLoaderDrawerProps {
  open: boolean;
  existingKinds: string[];
  onClose: () => void;
  onLoaded: (focusKind: string) => void;
  onMutated?: () => void;
}

const DEMO_SCHEMAS = [
  {
    kind: 'demo_author',
    shards: 2,
    replicas: 1,
    schema: {
      fields: [
        { name: 'name', type: 'text', analyzer: 'default', indexed: true, stored: true, offsets: true },
        { name: 'team', type: 'string', indexed: true, stored: true, fast: true },
        { name: 'country', type: 'string', indexed: true, stored: true, fast: true },
      ],
      references: [],
    },
  },
  {
    kind: 'demo_tag',
    shards: 1,
    replicas: 1,
    schema: {
      fields: [
        { name: 'label', type: 'string', indexed: true, stored: true, fast: true },
        { name: 'category', type: 'string', indexed: true, stored: true, fast: true },
      ],
      references: [],
    },
  },
  {
    kind: 'demo_article',
    shards: 2,
    replicas: 1,
    schema: {
      fields: [
        { name: 'title', type: 'text', analyzer: 'default', indexed: true, stored: true, offsets: true },
        { name: 'body', type: 'text', analyzer: 'default', indexed: true, stored: true, offsets: true },
        { name: 'views', type: 'u64', indexed: true, stored: true, fast: true },
        { name: 'published', type: 'boolean', indexed: true, stored: true, fast: true },
        { name: 'embedding', type: 'vector', dimensions: 4, metric: 'cosine', indexed: true, stored: true },
      ],
      references: [
        { name: 'by_author', target_kind: 'demo_author' },
        { name: 'tagged', target_kind: 'demo_tag' },
      ],
    },
  },
];

const DEMO_BULK_ITEMS = [
  // Authors
  { op: 'put', kind: 'demo_author', key: 'ada', fields: { name: 'Ada Lovelace', team: 'Core Engine', country: 'UK' } },
  { op: 'put', kind: 'demo_author', key: 'grace', fields: { name: 'Grace Hopper', team: 'Distributed Raft', country: 'US' } },
  { op: 'put', kind: 'demo_author', key: 'minsu', fields: { name: '김민수 (Minsu Kim)', team: 'Korean Search', country: 'KR' } },
  // Tags
  { op: 'put', kind: 'demo_tag', key: 'raft', fields: { label: 'multi-raft', category: 'distributed' } },
  { op: 'put', kind: 'demo_tag', key: 'vector', fields: { label: 'vector-search', category: 'ai' } },
  { op: 'put', kind: 'demo_tag', key: 'korean', fields: { label: 'korean-nlp', category: 'search' } },
  // Articles (with dense 4-d vectors + cross-shard references!)
  {
    op: 'put',
    kind: 'demo_article',
    key: 'art-1',
    fields: {
      title: 'Burnish Multi-Raft Distributed Consensus',
      body: 'Pure Zig search engine with per-shard Raft quorum durability, HLC snapshot isolation, and online shard splitting.',
      views: 1420,
      published: true,
      embedding: [0.92, 0.28, 0.14, 0.22],
    },
    references: {
      by_author: [{ kind: 'demo_author', key: 'grace' }],
      tagged: [{ kind: 'demo_tag', key: 'raft' }],
    },
  },
  {
    op: 'put',
    kind: 'demo_article',
    key: 'art-2',
    fields: {
      title: 'Hybrid BM25 and Vector Similarity Ranking',
      body: 'Combine lexical BM25 scoring with cosine HNSW nearest-neighbor vector search using Reciprocal Rank Fusion.',
      views: 980,
      published: true,
      embedding: [0.18, 0.94, 0.24, 0.15],
    },
    references: {
      by_author: [{ kind: 'demo_author', key: 'ada' }],
      tagged: [{ kind: 'demo_tag', key: 'vector' }],
    },
  },
  {
    op: 'put',
    kind: 'demo_article',
    key: 'art-3',
    fields: {
      title: '한국어 분산 검색과 CJK 바이그램 토큰 분석',
      body: '사전 없이 한국어 부분 문자열 매칭을 지원하는 CJK 2-gram 분석기와 분산 샤드 하이라이트 처리 구조를 소개합니다.',
      views: 760,
      published: true,
      embedding: [0.22, 0.31, 0.91, 0.17],
    },
    references: {
      by_author: [{ kind: 'demo_author', key: 'minsu' }],
      tagged: [{ kind: 'demo_tag', key: 'korean' }, { kind: 'demo_tag', key: 'raft' }],
    },
  },
  {
    op: 'put',
    kind: 'demo_article',
    key: 'art-4',
    fields: {
      title: 'Cross-Shard Multi-Hop Reference Joins at Scale',
      body: 'Traverse graph references across independently partitioned Raft shards with exact global corpus statistics.',
      views: 640,
      published: true,
      embedding: [0.85, 0.42, 0.19, 0.26],
    },
    references: {
      by_author: [{ kind: 'demo_author', key: 'grace' }],
      tagged: [{ kind: 'demo_tag', key: 'raft' }],
    },
  },
  {
    op: 'put',
    kind: 'demo_article',
    key: 'art-5',
    fields: {
      title: 'Semantic Vector Search with Quantized Embeddings (Draft)',
      body: 'Exploring cosine similarity neighborhoods and rotated quantization for low-RSS vector indexing in Zig.',
      views: 190,
      published: false,
      embedding: [0.15, 0.91, 0.32, 0.21],
    },
    references: {
      by_author: [{ kind: 'demo_author', key: 'ada' }],
      tagged: [{ kind: 'demo_tag', key: 'vector' }],
    },
  },
];

export const DemoLoaderDrawer: React.FC<DemoLoaderDrawerProps> = ({
  open,
  existingKinds,
  onClose,
  onLoaded,
  onMutated,
}) => {
  const [loading, setLoading] = useState(false);
  const [log, setLog] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState(false);

  const runLoad = async () => {
    setLoading(true);
    setError(null);
    setDone(false);
    setLog([]);

    const push = (msg: string) => setLog((prev) => [...prev, msg]);

    try {
      const freshCols = await apiRequest<{ collections: CollectionInfo[] }>('GET', '/v1/collections');
      const liveSet = new Set(freshCols.collections.map((c) => c.kind));

      for (const spec of DEMO_SCHEMAS) {
        if (liveSet.has(spec.kind)) {
          push(`Collection "${spec.kind}" already exists — reusing.`);
        } else {
          await apiRequest('PUT', `/v1/collections/${encodeURIComponent(spec.kind)}`, {
            shards: spec.shards,
            replicas: spec.replicas,
            fields: spec.schema.fields,
            references: spec.schema.references,
          });
          push(`Created collection "${spec.kind}" (${spec.shards} shard${spec.shards > 1 ? 's' : ''}).`);
        }
      }

      const bulkRes = await apiRequest<BulkResult>('POST', '/v1/bulk', { items: DEMO_BULK_ITEMS });
      if (bulkRes.phase === 'failed' || bulkRes.decision !== 'accepted') {
        throw new Error(`Bulk ingest did not succeed (decision=${bulkRes.decision}, phase=${bulkRes.phase}).`);
      }
      push(`Bulk-indexed ${bulkRes.succeeded}/${bulkRes.received} documents across 3 collections via POST /v1/bulk.`);
      setDone(true);
      onMutated?.();
    } catch (err) {
      setError(err instanceof ApiError ? `${err.code}${err.detail ? `: ${err.detail}` : ''}` : err instanceof Error ? err.message : 'Failed to load demo dataset');
    } finally {
      setLoading(false);
    }
  };

  const alreadyLoaded = DEMO_SCHEMAS.every((s) => existingKinds.includes(s.kind));

  return (
    <Drawer
      open={open}
      width={540}
      title="Load Interactive Demo Dataset"
      subtitle="Try Multi-Hop Joins, Highlight + BM25 Explain, Korean Analysis, and Vector Find Similar in 5 seconds."
      onClose={() => {
        if (!loading) onClose();
      }}
      footer={
        done ? (
          <>
            <button type="button" className="btn" onClick={onClose}>Close</button>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => {
                onLoaded('demo_article');
                onClose();
              }}
            >
              Explore demo_article <ArrowRight size={13} />
            </button>
          </>
        ) : (
          <>
            <button type="button" className="btn" disabled={loading} onClick={onClose}>Cancel</button>
            <button type="button" className="btn btn-primary" disabled={loading} onClick={() => void runLoad()}>
              <Sparkles size={13} /> {loading ? 'Loading Demo Data…' : alreadyLoaded ? 'Re-seed Demo Documents' : 'Load Demo Dataset'}
            </button>
          </>
        )
      }
    >
      {error && <div className="alert alert-error">{error}</div>}
      {done && (
        <div className="alert alert-ok">
          <CheckCircle2 size={15} />
          <span>Demo dataset is live! Open <strong>demo_article</strong> in Data &amp; Query or inspect its 3-way Relation ERD.</span>
        </div>
      )}

      <div className="ops-intro" style={{ marginBottom: 14 }}>
        Creates three isolated collections prefixed with <code>demo_</code> so your existing data stays completely untouched:
      </div>

      <div style={{ display: 'grid', gap: 10, marginBottom: 16 }}>
        <div className="builder-row" style={{ marginBottom: 0 }}>
          <div className="row" style={{ justifyContent: 'space-between' }}>
            <strong className="mono" style={{ fontSize: 12.5 }}><Database size={12} style={{ verticalAlign: -1, marginRight: 5 }} />demo_article</strong>
            <span className="badge badge-blue">2 shards · 5 docs</span>
          </div>
          <div className="muted" style={{ fontSize: 12 }}>
            <code>title</code> &amp; <code>body</code> (<code>offsets: true</code> for Highlight), <code>views</code> (<code>u64 fast</code> for sorting/range), <code>published</code> (<code>boolean</code>), <code>embedding</code> (4-d cosine vector for Find Similar), + refs <code>by_author → demo_author</code> &amp; <code>tagged → demo_tag</code>.
          </div>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
          <div className="builder-row" style={{ marginBottom: 0 }}>
            <div className="row" style={{ justifyContent: 'space-between' }}>
              <strong className="mono" style={{ fontSize: 12.5 }}><Layers size={12} style={{ verticalAlign: -1, marginRight: 5 }} />demo_author</strong>
              <span className="badge">2 shards · 3 docs</span>
            </div>
            <div className="muted" style={{ fontSize: 12 }}>Ada, Grace, 김민수 across separate Raft shards.</div>
          </div>
          <div className="builder-row" style={{ marginBottom: 0 }}>
            <div className="row" style={{ justifyContent: 'space-between' }}>
              <strong className="mono" style={{ fontSize: 12.5 }}><Layers size={12} style={{ verticalAlign: -1, marginRight: 5 }} />demo_tag</strong>
              <span className="badge">1 shard · 3 docs</span>
            </div>
            <div className="muted" style={{ fontSize: 12 }}><code>multi-raft</code>, <code>vector-search</code>, <code>korean-nlp</code>.</div>
          </div>
        </div>
      </div>

      {log.length > 0 && (
        <div className="code-box" style={{ maxHeight: 160 }}>
          {log.map((line, i) => (
            <div key={i}>✓ {line}</div>
          ))}
        </div>
      )}
    </Drawer>
  );
};
