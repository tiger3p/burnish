import { stringifyJsonLossless } from '../../api/client';
import type { SearchHit } from '../../api/types';

export interface QueryHistoryEntry {
  id: string;
  name?: string;
  ts: number;
  kind: string;
  dsl: string;
  hits?: number;
  tookMs?: number;
}

export interface ConsoleTab {
  id: string;
  title: string;
  mode: 'dsl' | 'rest';
  kind: string;
  dslText: string;
  restMethod: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  restPath: string;
  restBody: string;
}

export const HISTORY_KEY = 'burnish_query_history_v2';
export const SAVED_KEY = 'burnish_saved_queries_v2';
export const TABS_KEY = 'burnish_console_tabs_v2';
export const MAX_TABS = 10;

export const REST_PRESETS: Array<{ label: string; method: ConsoleTab['restMethod']; path: string; body?: string }> = [
  { label: 'GET /v1/admin/cluster', method: 'GET', path: '/v1/admin/cluster' },
  { label: 'GET /v1/collections', method: 'GET', path: '/v1/collections' },
  { label: 'GET /v1/admin/jobs', method: 'GET', path: '/v1/admin/jobs' },
  { label: 'GET /v1/cluster/metrics', method: 'GET', path: '/v1/cluster/metrics' },
  { label: 'POST /v1/analyze', method: 'POST', path: '/v1/analyze', body: '{\n  "analyzer": "default",\n  "text": "Burnish 한국어 분석"\n}' },
  { label: 'POST /v1/search', method: 'POST', path: '/v1/search', body: '{\n  "kinds": ["article"],\n  "query": "match_all",\n  "source": true,\n  "limit": 10\n}' },
  { label: 'GET /v1/routes', method: 'GET', path: '/v1/routes' },
  { label: 'GET /healthz', method: 'GET', path: '/healthz' },
];

export function makeTab(idx: number, defaultKind: string, overrides?: Partial<ConsoleTab>): ConsoleTab {
  const k = overrides?.kind || defaultKind || 'article';
  return {
    id: `tab-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    title: `Query ${idx}`,
    mode: 'dsl',
    kind: k,
    dslText: JSON.stringify({ kinds: [k], query: 'match_all', source: true, limit: 20 }, null, 2),
    restMethod: 'GET',
    restPath: '/v1/admin/cluster',
    restBody: '{}',
    ...overrides,
  };
}

export function loadSavedTabs(defaultKind: string): ConsoleTab[] {
  try {
    const raw = localStorage.getItem(TABS_KEY);
    if (!raw) return [makeTab(1, defaultKind)];
    const parsed = JSON.parse(raw) as unknown;
    if (!Array.isArray(parsed) || parsed.length === 0) return [makeTab(1, defaultKind)];
    const valid: ConsoleTab[] = [];
    for (let i = 0; i < parsed.length && valid.length < MAX_TABS; i++) {
      const rawTab = parsed[i];
      if (!rawTab || typeof rawTab !== 'object') continue;
      const t = rawTab as Partial<ConsoleTab>;
      if (typeof t.id !== 'string' || typeof t.dslText !== 'string') continue;
      const base = makeTab(valid.length + 1, defaultKind);
      const validMethods: ConsoleTab['restMethod'][] = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];
      valid.push({
        id: t.id,
        title: typeof t.title === 'string' && t.title.trim() ? t.title : base.title,
        mode: t.mode === 'rest' ? 'rest' : 'dsl',
        kind: typeof t.kind === 'string' && t.kind ? t.kind : base.kind,
        dslText: t.dslText,
        restMethod: validMethods.includes(t.restMethod as ConsoleTab['restMethod'])
          ? (t.restMethod as ConsoleTab['restMethod'])
          : base.restMethod,
        restPath: typeof t.restPath === 'string' ? t.restPath : base.restPath,
        restBody: typeof t.restBody === 'string' ? t.restBody : base.restBody,
      });
    }
    return valid.length > 0 ? valid : [makeTab(1, defaultKind)];
  } catch {
    return [makeTab(1, defaultKind)];
  }
}

export function saveTabs(tabs: ConsoleTab[]) {
  try {
    localStorage.setItem(TABS_KEY, JSON.stringify(tabs.slice(0, MAX_TABS)));
  } catch {
    // ignore
  }
}

export function loadJsonList(key: string): QueryHistoryEntry[] {
  try {
    const raw = localStorage.getItem(key);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as unknown;
    return Array.isArray(parsed) ? (parsed as QueryHistoryEntry[]) : [];
  } catch {
    return [];
  }
}

export function saveJsonList(key: string, items: QueryHistoryEntry[]) {
  try {
    localStorage.setItem(key, JSON.stringify(items));
  } catch {
    // ignore
  }
}

export function hitKeyString(hit: SearchHit): string {
  return `${hit.kind}:${hit.key ?? hit.key_hex ?? '(unknown)'}`;
}

export function compactDenseVectors(v: unknown): unknown {
  if (Array.isArray(v)) {
    if (v.length >= 4 && v.every((n) => typeof n === 'number')) {
      const preview = v.slice(0, 3).map((n) => Number(n.toFixed(3))).join(', ');
      return `[${v.length}-dim: ${preview}, ...]`;
    }
    return v.map(compactDenseVectors);
  }
  if (v !== null && typeof v === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
      out[k] = compactDenseVectors(val);
    }
    return out;
  }
  return v;
}

export function formatSourceCompact(src: Record<string, unknown>): string {
  return stringifyJsonLossless(compactDenseVectors(src), 2);
}

export function buildCurlCommand(method: string, path: string, body?: string): string {
  const origin = window.location.origin;
  const lines = [`curl -X ${method} '${origin}${path}'`, `  -H 'Authorization: Bearer <API_KEY_OR_TOKEN>'`];
  if (body && body.trim() && method !== 'GET' && method !== 'DELETE') {
    lines.push(`  -H 'Content-Type: application/json'`);
    lines.push(`  -d '${body.replace(/'/g, `'\\''`)}'`);
  }
  return lines.join(' \\\n');
}

export function decodeSnippetEntities(text: string): string {
  return text
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&amp;/g, '&');
}

