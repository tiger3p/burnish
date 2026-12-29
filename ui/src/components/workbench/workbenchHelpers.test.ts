import { describe, expect, it } from 'vitest';
import { ApiError, formatApiError } from '../../api/client';
import {
  buildCsvItem,
  coerceCsvCell,
  inferColumnMapping,
  normalizeBulkObject,
  parseReferenceCell,
} from './bulkImportHelpers';
import { decodeSnippetEntities } from './queryConsoleHelpers';
import {
  buildFilterNode,
  escapeCsvCell,
  isTextFieldType,
  parseRangeBound,
  splitSortSpec,
  validateFilterRule,
} from './searchPlaygroundHelpers';

describe('formatApiError', () => {
  it('formats ApiError with optional path and plain Error', () => {
    expect(formatApiError(new ApiError(400, 'invalid_dsl', 'bad range', 'query.range'))).toBe(
      'invalid_dsl: bad range (query.range)',
    );
    expect(formatApiError(new Error('network down'))).toBe('network down');
    expect(formatApiError(null, 'fallback')).toBe('fallback');
  });
});

describe('bulkImportHelpers', () => {
  it('coerces typed CSV cells and parses references cleanly', () => {
    expect(coerceCsvCell('42', 'integer')).toBe(42);
    expect(coerceCsvCell('9007199254740993', 'integer')).toBe(9007199254740993n);
    expect(coerceCsvCell('true', 'boolean')).toBe(true);
    expect(parseReferenceCell('user:alice, bob', 'author')).toEqual([
      { kind: 'user', key: 'alice' },
      { kind: 'author', key: 'bob' },
    ]);
  });

  it('maps CSV columns and normalizes bulk objects', () => {
    const mappings = inferColumnMapping(['key', 'title', 'views'], null);
    const built = buildCsvItem(['doc-1', 'Hello', '120'], 1, 'article', 0, 'row', mappings);
    expect(built).toEqual({
      op: 'put',
      kind: 'article',
      key: 'doc-1',
      fields: { title: 'Hello', views: 120 },
    });

    const norm = normalizeBulkObject({ key: 'k1', title: 'Hi' }, 'article', 0);
    expect(norm).toEqual({
      op: 'put',
      kind: 'article',
      key: 'k1',
      fields: { title: 'Hi' },
    });
  });
});

describe('searchPlaygroundHelpers & queryConsoleHelpers', () => {
  it('builds range and exists DSL nodes and escapes CSV cells', () => {
    expect(parseRangeBound('100', 'i64')).toBe(100n);
    expect(
      buildFilterNode(
        { id: '1', field: 'price', op: 'range', value: '', min: '10', max: '50' },
        { name: 'price', type: 'u64' },
      ),
    ).toEqual({ range: { field: 'price', gte: 10n, lte: 50n } });
    expect(escapeCsvCell('a,"b"')).toBe('"a,""b"""');
    expect(decodeSnippetEntities('&lt;b&gt;hi&amp;bye&lt;/b&gt;')).toBe('<b>hi&bye</b>');
    expect(isTextFieldType('text')).toBe(true);
    expect(isTextFieldType('ip')).toBe(false);
    expect(splitSortSpec('meta:score:desc')).toEqual({ fieldName: 'meta:score', dir: 'desc' });
    expect(
      validateFilterRule(
        { id: '1', field: 'price', op: 'range', value: '', min: '10', max: '99.5' },
        { name: 'price', type: 'u64' },
      ),
    ).toContain('Invalid u64 maximum');
    expect(
      validateFilterRule(
        { id: '1', field: 'price', op: 'range', value: '', min: '10', max: '100' },
        { name: 'price', type: 'u64' },
      ),
    ).toBeNull();
  });
});
