import { parseExactInt64, parseJsonLossless } from '../../api/client';
import type { CollectionInfo } from '../../api/types';

export type ColumnType = 'auto' | 'string' | 'integer' | 'number' | 'boolean' | 'json' | 'reference';

export interface ColumnMapping {
  index: number;
  source: string;
  target: string;
  include: boolean;
  type: ColumnType;
  refTargetKind: string;
}

export interface ParsedRow {
  line: number;
  item?: Record<string, unknown>;
  error?: string;
}

export interface StreamProgress {
  phase: 'starting' | 'streaming' | 'sealing' | 'cancelling' | 'done' | 'cancelled' | 'error';
  bytesRead: number;
  totalBytes: number;
  pages: number;
  sent: number;
  succeeded: number;
  rejected: number;
  rowsPerSec: number;
  sessionId?: string;
}

export const STREAM_CHUNK_BYTES = 256 * 1024;
export const PREVIEW_SAMPLE_BYTES = 64 * 1024;
export const MAX_PAGE_BYTES = 256 * 1024; // Comfortably below burnish-http 512 KiB default wire page ceiling
export const DEFAULT_BATCH_SIZE = 500;
export const MAX_APPEND_CONCURRENCY = 4;
export const MAX_DISPLAYED_REJECTIONS = 200;

/**
 * Fast, allocation-free conservative byte-length estimate for JSON values so streaming
 * batching avoids per-row `JSON.stringify` + `TextEncoder.encode` double work.
 */
export function estimateJsonBytes(value: unknown): number {
  if (value === null || value === undefined) return 4;
  switch (typeof value) {
    case 'boolean':
      return value ? 4 : 5;
    case 'number':
      return 16;
    case 'bigint':
      return value.toString().length;
    case 'string':
      // Conservative UTF-8 worst-case multiplier (`* 3 + 2`, covers 3-byte CJK/Korean) without allocating encoded buffers.
      return value.length * 3 + 2;
    case 'object': {
      if (Array.isArray(value)) {
        let sum = 2;
        for (let i = 0; i < value.length; i++) {
          sum += estimateJsonBytes(value[i]) + 1;
        }
        return sum;
      }
      let sum = 2;
      for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
        sum += k.length * 2 + 4 + estimateJsonBytes(v);
      }
      return sum;
    }
    default:
      return 8;
  }
}

export const RESERVED_BULK_KEYS = new Set([
  'op',
  'kind',
  'key',
  'existence',
  'revision',
  'incarnation',
  'schema_constraint',
  'fields',
  'references',
  'clear',
  'reference_edits',
  'ttl_ms',
  'expires_at_ms',
]);

export const OPTIONAL_META_KEYS = [
  'existence',
  'revision',
  'incarnation',
  'schema_constraint',
  'references',
  'clear',
  'reference_edits',
  'ttl_ms',
  'expires_at_ms',
] as const;

export function inferColumnMapping(headers: string[], col: CollectionInfo | null): ColumnMapping[] {
  const schemaFields = new Map((col?.schema.fields ?? []).map((f) => [f.name, f]));
  const schemaRefs = new Map((col?.schema.references ?? []).map((r) => [r.name, r]));

  return headers.map((rawName, index) => {
    const name = rawName.trim() || `col_${index}`;
    const refSpec = schemaRefs.get(name);
    if (refSpec) {
      return {
        index,
        source: name,
        target: name,
        include: true,
        type: 'reference',
        refTargetKind: refSpec.target_kind ?? '',
      };
    }
    const fieldSpec = schemaFields.get(name);
    let colType: ColumnType = 'auto';
    if (fieldSpec) {
      if (fieldSpec.type === 'u64' || fieldSpec.type === 'i64') colType = 'integer';
      else if (fieldSpec.type === 'f64' || fieldSpec.type === 'f32') colType = 'number';
      else if (fieldSpec.type === 'boolean') colType = 'boolean';
      else if (fieldSpec.type === 'json' || fieldSpec.type === 'vector') colType = 'json';
      else colType = 'string';
    }
    return {
      index,
      source: name,
      target: name,
      include: true,
      type: colType,
      refTargetKind: '',
    };
  });
}

export function coerceCsvCell(raw: string, type: ColumnType): unknown {
  const trimmed = raw.trim();
  if (type === 'string') return raw;
  if (type === 'boolean') {
    const low = trimmed.toLowerCase();
    if (low === 'true' || low === '1') return true;
    if (low === 'false' || low === '0') return false;
    throw new Error(`Invalid boolean "${raw}"`);
  }
  if (type === 'integer') {
    if (!/^-?\d+$/.test(trimmed)) throw new Error(`Invalid integer "${raw}"`);
    const v = parseExactInt64(trimmed, trimmed.startsWith('-') ? 'i64' : 'u64');
    if (v === null) throw new Error(`Integer out of 64-bit range "${raw}"`);
    const n = Number(trimmed);
    return Number.isSafeInteger(n) ? n : v;
  }
  if (type === 'number') {
    const n = Number(trimmed);
    if (!trimmed || !Number.isFinite(n)) throw new Error(`Invalid number "${raw}"`);
    return n;
  }
  if (type === 'json') {
    return parseJsonLossless(trimmed);
  }
  // auto: preserve leading-zero codes (zip codes, SKUs) as string
  if (trimmed === '') return '';
  if (trimmed === 'true') return true;
  if (trimmed === 'false') return false;
  if (!/^-?0\d/.test(trimmed)) {
    if (/^-?\d+$/.test(trimmed)) {
      const n = Number(trimmed);
      if (Number.isSafeInteger(n)) return n;
      const bi = parseExactInt64(trimmed, trimmed.startsWith('-') ? 'i64' : 'u64');
      if (bi !== null) return bi;
    } else if (/^-?\d+(\.\d+)?([eE][+-]?\d+)?$/.test(trimmed)) {
      const n = Number(trimmed);
      if (Number.isFinite(n)) return n;
    }
  }
  return raw;
}

export function parseReferenceCell(raw: string, defaultTargetKind: string): Array<{ kind: string; key: string }> {
  const trimmed = raw.trim();
  if (!trimmed) return [];
  if (trimmed.startsWith('[')) {
    const parsed: unknown = JSON.parse(trimmed);
    if (!Array.isArray(parsed)) throw new Error('Reference JSON must be an array.');
    return parsed.map((entry) => {
      if (typeof entry === 'string') {
        const sep = entry.indexOf(':');
        if (sep > 0) return { kind: entry.slice(0, sep), key: entry.slice(sep + 1) };
        if (!defaultTargetKind) throw new Error(`Missing target kind for reference "${entry}".`);
        return { kind: defaultTargetKind, key: entry };
      }
      if (entry && typeof entry === 'object' && typeof (entry as { key?: unknown }).key === 'string') {
        const e = entry as { kind?: string; key: string };
        const kind = e.kind || defaultTargetKind;
        if (!kind) throw new Error(`Missing target kind for reference key "${e.key}".`);
        return { kind, key: e.key };
      }
      throw new Error('Invalid reference entry.');
    });
  }
  return trimmed
    .split(/[;,]/)
    .map((tok) => tok.trim())
    .filter(Boolean)
    .map((tok) => {
      const sep = tok.indexOf(':');
      if (sep > 0) return { kind: tok.slice(0, sep).trim(), key: tok.slice(sep + 1).trim() };
      if (!defaultTargetKind) throw new Error(`Missing target kind for reference "${tok}".`);
      return { kind: defaultTargetKind, key: tok };
    });
}

export function buildCsvItem(
  row: string[],
  rowNum: number,
  defaultKind: string,
  keyColIdx: number, // -1 => auto-generate
  keyPrefix: string,
  mappings: ColumnMapping[],
): Record<string, unknown> {
  if (!defaultKind) throw new Error('No active collection selected for CSV/TSV import.');
  let key: string;
  if (keyColIdx >= 0) {
    const rawKey = (row[keyColIdx] ?? '').trim();
    if (!rawKey) throw new Error(`Row #${rowNum}: missing value in key column.`);
    key = rawKey;
  } else {
    key = `${keyPrefix}-${rowNum}`;
  }

  const fields: Record<string, unknown> = {};
  const references: Record<string, Array<{ kind: string; key: string }>> = {};
  let refCount = 0;

  for (const m of mappings) {
    if (!m.include) continue;
    // Skip key column only if it's named key/_key and mapped to itself (preserve `id` if included).
    if (m.index === keyColIdx && (m.source === 'key' || m.source === '_key') && m.target === m.source) continue;
    const rawVal = row[m.index] ?? '';
    if (rawVal === '' && m.type !== 'string') continue;
    const targetName = m.target.trim();
    if (!targetName) continue;

    if (m.type === 'reference') {
      const refs = parseReferenceCell(rawVal, m.refTargetKind.trim());
      if (refs.length > 0) {
        references[targetName] = refs;
        refCount += 1;
      }
    } else {
      fields[targetName] = coerceCsvCell(rawVal, m.type);
    }
  }

  if (Object.keys(fields).length === 0 && refCount === 0) {
    throw new Error(`Row #${rowNum}: no non-empty mapped fields or references.`);
  }
  const out: Record<string, unknown> = { op: 'put', kind: defaultKind, key, fields };
  if (refCount > 0) out.references = references;
  return out;
}

/**
 * Lossless JSON bulk item normalizer:
 * - Preserves ALL OCC / TTL / reference / clear keys on both canonical and flat objects.
 * - Preserves user `id` field when `key` or `_key` is provided (never silently drops fields!).
 */
export function normalizeBulkObject(obj: Record<string, unknown>, defaultKind: string, idx: number): Record<string, unknown> {
  const op = typeof obj.op === 'string' ? obj.op : 'put';
  if (op !== 'put' && op !== 'patch' && op !== 'delete') {
    throw new Error(`Invalid op "${op}" (expected put, patch, or delete).`);
  }
  const kind = typeof obj.kind === 'string' && obj.kind.trim() ? obj.kind.trim() : defaultKind;
  if (!kind) throw new Error('Missing "kind" and no active collection selected.');

  let rawKey: unknown;
  let consumedAlias: '_key' | null = null;
  if (obj.key !== undefined && obj.key !== null && String(obj.key).trim() !== '') {
    rawKey = obj.key;
  } else if (obj._key !== undefined && obj._key !== null && String(obj._key).trim() !== '') {
    rawKey = obj._key;
    consumedAlias = '_key';
  } else if (obj.id !== undefined && obj.id !== null && String(obj.id).trim() !== '') {
    rawKey = obj.id;
  }
  const key =
    typeof rawKey === 'string' || typeof rawKey === 'number' || typeof rawKey === 'bigint'
      ? String(rawKey).trim()
      : '';
  if (!key) throw new Error(`Missing "key" (or "_key"/"id") on item #${idx + 1}.`);

  const out: Record<string, unknown> = { op, kind, key };
  if (op === 'delete') {
    for (const mk of ['existence', 'revision', 'incarnation', 'schema_constraint'] as const) {
      if (obj[mk] !== undefined) out[mk] = obj[mk];
    }
    return out;
  }

  for (const mk of OPTIONAL_META_KEYS) {
    if (obj[mk] !== undefined) out[mk] = obj[mk];
  }

  if (obj.fields && typeof obj.fields === 'object' && !Array.isArray(obj.fields)) {
    out.fields = obj.fields;
    return out;
  }

  // Flat shorthand: preserve every non-reserved field (keep `id` if present!)
  const fields: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (RESERVED_BULK_KEYS.has(k)) continue;
    if (consumedAlias === '_key' && k === '_key') continue;
    fields[k] = v;
  }
  if (Object.keys(fields).length === 0 && !out.references && !out.clear && !out.reference_edits) {
    throw new Error('No document fields provided (include "fields": {...} or flat field properties).');
  }
  if (Object.keys(fields).length > 0) out.fields = fields;
  return out;
}

export function isWholeJsonDocumentSample(sample: string): boolean {
  const trimmed = sample.trimStart();
  if (trimmed.startsWith('[')) return true;
  if (!trimmed.startsWith('{')) return false;
  const nl = trimmed.indexOf('\n');
  if (nl === -1) return true;
  const firstLine = trimmed.slice(0, nl).trim();
  try {
    const parsed: unknown = parseJsonLossless(firstLine);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      if (Array.isArray((parsed as { items?: unknown }).items)) return true;
      return false;
    }
    return true;
  } catch {
    // Pretty-printed multi-line `{ ... }` JSON document
    return true;
  }
}

export function parseJsonlSample(raw: string, defaultKind: string): ParsedRow[] {
  const trimmed = raw.trim();
  if (!trimmed) return [];

  if (trimmed.startsWith('[') || (trimmed.startsWith('{') && !trimmed.includes('\n{'))) {
    try {
      const parsed: unknown = parseJsonLossless(trimmed);
      const arr = Array.isArray(parsed)
        ? parsed
        : parsed && typeof parsed === 'object' && Array.isArray((parsed as { items?: unknown }).items)
          ? (parsed as { items: unknown[] }).items
          : [parsed];
      return arr.map((entry, idx) => {
        if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
          return { line: idx + 1, error: 'Each item must be a JSON object.' };
        }
        try {
          return { line: idx + 1, item: normalizeBulkObject(entry as Record<string, unknown>, defaultKind, idx) };
        } catch (err) {
          return { line: idx + 1, error: err instanceof Error ? err.message : 'Invalid item' };
        }
      });
    } catch {
      // Fall through to NDJSON line-by-line
    }
  }

  const lines = raw.split(/\r?\n/);
  const rows: ParsedRow[] = [];
  let itemIdx = 0;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line) continue;
    try {
      const parsed: unknown = parseJsonLossless(line);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        rows.push({ line: i + 1, error: 'Line must be a JSON object.' });
      } else {
        rows.push({
          line: i + 1,
          item: normalizeBulkObject(parsed as Record<string, unknown>, defaultKind, itemIdx),
        });
      }
    } catch (err) {
      rows.push({ line: i + 1, error: err instanceof Error ? err.message : 'JSON parse error' });
    }
    itemIdx += 1;
  }
  return rows;
}

export function buildExampleNdjson(col: CollectionInfo | null): string {
  const kind = col?.kind ?? 'article';
  const fields = col?.schema.fields ?? [];
  const sampleFields = (n: number): Record<string, unknown> => {
    if (fields.length === 0) return { title: `Sample document ${n}`, views: n * 100 };
    const out: Record<string, unknown> = {};
    for (const f of fields) {
      if (f.type === 'text' || f.type === 'keyword' || f.type === 'string') out[f.name] = `Sample ${f.name} ${n}`;
      else if (f.type === 'u64' || f.type === 'i64') out[f.name] = n * 100;
      else if (f.type === 'f64' || f.type === 'f32') out[f.name] = Number((n * 1.5).toFixed(2));
      else if (f.type === 'boolean') out[f.name] = n % 2 === 1;
      else if (f.type === 'vector' && f.vector_kind !== 'sparse') {
        const dims = Math.max(1, f.dimensions ?? 4);
        out[f.name] = Array.from({ length: dims }, (_, i) => Number((((i + n) % 5) * 0.2 + 0.1).toFixed(2)));
      }
    }
    return out;
  };
  return [1, 2, 3]
    .map((n) => JSON.stringify({ key: `bulk-${n}`, kind, fields: sampleFields(n) }))
    .join('\n');
}

export function buildExampleCsv(col: CollectionInfo | null): string {
  const fields = (col?.schema.fields ?? []).filter((f) => f.type !== 'vector' && f.type !== 'json');
  if (fields.length === 0) {
    return 'key,title,views\r\ncsv-1,"Hello, ""Burnish""\r\nMultiline",120\r\ncsv-2,Streaming CSV Import,250\r\n';
  }
  const header = ['key', ...fields.map((f) => f.name)].join(',');
  const rows = [1, 2, 3].map((n) => {
    const cells = [`csv-${n}`];
    for (const f of fields) {
      if (f.type === 'u64' || f.type === 'i64') cells.push(String(n * 100));
      else if (f.type === 'f64' || f.type === 'f32') cells.push((n * 1.5).toFixed(2));
      else if (f.type === 'boolean') cells.push(n % 2 === 1 ? 'true' : 'false');
      else cells.push(`"Sample ${f.name} ${n}"`);
    }
    return cells.join(',');
  });
  return [header, ...rows].join('\r\n') + '\r\n';
}

