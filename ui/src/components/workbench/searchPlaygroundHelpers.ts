import { parseExactInt64, stringifyJsonLossless } from '../../api/client';
import type { CollectionField, SearchHit } from '../../api/types';

export type FilterOp = 'prefix' | 'term' | 'fuzzy' | 'range' | 'bool_true' | 'bool_false' | 'exists';

export interface FilterRule {
  id: string;
  field: string;
  op: FilterOp;
  value: string;
  min: string;
  max: string;
}

export interface PageSnapshot {
  hits: SearchHit[];
  cursor?: string;
  sequence?: number;
}

export function hitKeyString(hit: SearchHit): string {
  return hit.key ?? hit.key_hex ?? '(unknown)';
}

export function isNumericFieldType(t: string): boolean {
  return t === 'u64' || t === 'i64' || t === 'f64' || t === 'f32' || t === 'date';
}

export function isTextFieldType(t: string): boolean {
  return t === 'text' || t === 'string';
}

export function splitSortSpec(spec: string): { fieldName: string; dir: 'asc' | 'desc' } {
  const idx = spec.lastIndexOf(':');
  if (idx <= 0) return { fieldName: spec, dir: 'asc' };
  const dir = spec.slice(idx + 1) === 'desc' ? 'desc' : 'asc';
  return { fieldName: spec.slice(0, idx), dir };
}

export function validateFilterRule(rule: FilterRule, fieldDef: CollectionField | undefined): string | null {
  if (!rule.field || rule.op !== 'range') return null;
  const minStr = rule.min.trim();
  const maxStr = rule.max.trim();
  const ftype = fieldDef?.type ?? 'number';
  if (minStr && parseRangeBound(minStr, fieldDef?.type) === null) {
    return `Invalid ${ftype} minimum "${minStr}" for field "${rule.field}"`;
  }
  if (maxStr && parseRangeBound(maxStr, fieldDef?.type) === null) {
    return `Invalid ${ftype} maximum "${maxStr}" for field "${rule.field}"`;
  }
  return null;
}

export function analyticsKindForField(f: CollectionField): string | null {
  // Core stores numeric, date, and boolean fields in columnar fast storage unconditionally (`schema.zig:78`).
  if (f.type === 'u64' || f.type === 'i64' || f.type === 'f64' || f.type === 'f32' || f.type === 'date' || f.type === 'boolean') {
    return f.type;
  }
  if (f.fast && (f.type === 'string' || f.type === 'text')) return 'string';
  return null;
}

export function defaultOpForField(f: CollectionField | undefined): FilterOp {
  if (!f) return 'prefix';
  if (isNumericFieldType(f.type)) return 'range';
  if (f.type === 'boolean') return 'bool_true';
  if (f.type === 'text' || f.type === 'string') return 'prefix';
  return 'exists';
}

export function parseRangeBound(raw: string, fieldType: string | undefined): number | bigint | string | null {
  if (fieldType === 'u64') return parseExactInt64(raw, 'u64');
  if (fieldType === 'i64') return parseExactInt64(raw, 'i64');
  if (fieldType === 'date') {
    const asInt = parseExactInt64(raw, 'i64');
    if (asInt !== null) return asInt;
    return raw.length > 0 ? raw : null;
  }
  const n = Number(raw);
  return Number.isFinite(n) ? n : null;
}

export function buildTextClause(field: string, fieldType: string | undefined, mode: 'prefix' | 'term' | 'fuzzy', text: string): Record<string, unknown> {
  if (fieldType === 'text') {
    if (mode === 'term') return { match: { field, text, operator: 'and' } };
    if (mode === 'fuzzy') return { match: { field, text, fuzziness: 1 } };
    return /\s|[^\x20-\x7E]/.test(text)
      ? { match: { field, text } }
      : { or: [{ match: { field, text } }, { prefix: { field, text, case_insensitive: true } }] };
  }
  if (mode === 'term') return { term: { field, value: text } };
  if (mode === 'fuzzy') return { fuzzy: { field, text, max_edits: 1, case_insensitive: true } };
  return { prefix: { field, text, case_insensitive: true } };
}

export function buildFilterNode(rule: FilterRule, fieldDef: CollectionField | undefined): Record<string, unknown> | null {
  if (!rule.field) return null;
  if (rule.op === 'exists') return { exists: rule.field };
  if (rule.op === 'bool_true' || rule.op === 'bool_false') {
    return { term: { field: rule.field, value: rule.op === 'bool_true' } };
  }
  if (rule.op === 'range') {
    const minStr = rule.min.trim();
    const maxStr = rule.max.trim();
    if (!minStr && !maxStr) return null;
    const rangeObj: Record<string, unknown> = { field: rule.field };
    if (minStr) {
      const minVal = parseRangeBound(minStr, fieldDef?.type);
      if (minVal === null) return null;
      rangeObj.gte = minVal;
    }
    if (maxStr) {
      const maxVal = parseRangeBound(maxStr, fieldDef?.type);
      if (maxVal === null) return null;
      rangeObj.lte = maxVal;
    }
    return { range: rangeObj };
  }
  const val = rule.value.trim();
  if (!val) return null;
  return buildTextClause(rule.field, fieldDef?.type, rule.op, val);
}

export function downloadBlob(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export function escapeCsvCell(v: unknown): string {
  const s = v === null || v === undefined ? '' : typeof v === 'object' ? stringifyJsonLossless(v) : String(v);
  if (/[",\n\r]/.test(s)) return `"${s.replace(/"/g, '""')}"`;
  return s;
}

