import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Search,
  RefreshCw,
  Plus,
  X,
  Filter,
  Sparkles,
  Code2,
  Download,
  Upload,
  ChevronLeft,
  ChevronRight,
  Link2,
  Trash2,
  Columns3,
} from 'lucide-react';
import { ApiError, apiRequest, stringifyJsonLossless } from '../../api/client';
import type { CollectionField, CollectionInfo, SearchResult } from '../../api/types';
import { ConfirmDialog } from '../ConfirmDialog';
import { DropdownMenu, type MenuAction } from '../DropdownMenu';
import type { DocTarget } from './DocPreviewDrawer';

import {
  type FilterOp,
  type FilterRule,
  type PageSnapshot,
  analyticsKindForField,
  buildFilterNode,
  buildTextClause,
  defaultOpForField,
  downloadBlob,
  escapeCsvCell,
  hitKeyString,
  isNumericFieldType,
  isTextFieldType,
  splitSortSpec,
  validateFilterRule,
} from './searchPlaygroundHelpers';
const CURSOR_LIFETIME_MS = 120_000;
const CURSOR_CLOSE_SAFETY_MARGIN_MS = 5_000;

export interface SimilaritySeed {
  sourceKey: string;
  field: string;
  vector: number[];
}

interface SearchPlaygroundProps {
  collection: CollectionInfo;
  canWrite: boolean;
  canDelete?: boolean;
  reloadToken: number;
  externalSimilarity?: SimilaritySeed | null;
  onClearExternalSimilarity?: () => void;
  onInspectDoc: (target: DocTarget) => void;
  onShowDsl: (dslJson: string) => void;
  onOpenBulkImport: () => void;
  onOpenNewDoc: () => void;
  onBulkDelete?: (keys: string[]) => Promise<void>;
}

export const SearchPlayground: React.FC<SearchPlaygroundProps> = ({
  collection,
  canWrite,
  canDelete = false,
  reloadToken,
  externalSimilarity,
  onClearExternalSimilarity,
  onInspectDoc,
  onShowDsl,
  onOpenBulkImport,
  onOpenNewDoc,
  onBulkDelete,
}) => {
  const [searchText, setSearchText] = useState('');
  const [matchMode, setMatchMode] = useState<'prefix' | 'term' | 'fuzzy'>('prefix');
  const [filters, setFilters] = useState<FilterRule[]>([]);
  const [sortSpec, setSortSpec] = useState<string>('');
  const [pageSize, setPageSize] = useState<number>(20);
  const [similarity, setSimilarity] = useState<SimilaritySeed | null>(externalSimilarity ?? null);

  const [pages, setPages] = useState<PageSnapshot[]>([]);
  const [pageIndex, setPageIndex] = useState(0);
  const [totalCount, setTotalCount] = useState(0);
  const [totalRelation, setTotalRelation] = useState<string>('eq');
  const [tookMs, setTookMs] = useState<number | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Multi-select bulk delete
  const [selectedKeys, setSelectedKeys] = useState<string[]>([]);
  const [bulkDelOpen, setBulkDelOpen] = useState(false);
  const [bulkDeleting, setBulkDeleting] = useState(false);
  const [bulkDelErr, setBulkDelErr] = useState<string | null>(null);

  // Custom visible columns picker
  const colStorageKey = `burnish_cols_${collection.kind}`;
  const [colPickerOpen, setColPickerOpen] = useState(false);
  const colPickerRef = useRef<HTMLDivElement>(null);
  const [customColNames, setCustomColNames] = useState<string[] | null>(() => {
    try {
      const raw = localStorage.getItem(colStorageKey);
      if (!raw) return null;
      const parsed = JSON.parse(raw) as unknown;
      return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === 'string') : null;
    } catch {
      return null;
    }
  });

  useEffect(() => {
    if (!colPickerOpen) return;
    const onDown = (e: MouseEvent) => {
      if (colPickerRef.current && !colPickerRef.current.contains(e.target as Node)) {
        setColPickerOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setColPickerOpen(false);
    };
    document.addEventListener('mousedown', onDown);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDown);
      document.removeEventListener('keydown', onKey);
    };
  }, [colPickerOpen]);

  const activeCursorRef = useRef<string | null>(null);
  const activeCursorExpiresAtRef = useRef<number>(0);
  const debounceRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const mountedRef = useRef(true);
  const reqSeqRef = useRef(0);
  const didMountFilterRef = useRef(false);

  useEffect(() => {
    if (externalSimilarity) setSimilarity(externalSimilarity);
  }, [externalSimilarity]);

  const closeCursor = useCallback((cursor: string | null | undefined) => {
    if (!cursor) return;
    void apiRequest('POST', '/v1/pages/close', { cursor }).catch(() => {});
  }, []);

  const closeActiveCursor = useCallback(() => {
    const c = activeCursorRef.current;
    const expiresAt = activeCursorExpiresAtRef.current;
    activeCursorRef.current = null;
    activeCursorExpiresAtRef.current = 0;
    if (!c || Date.now() >= expiresAt) return;
    closeCursor(c);
  }, [closeCursor]);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      reqSeqRef.current += 1;
      if (debounceRef.current) clearTimeout(debounceRef.current);
      closeActiveCursor();
    };
  }, [closeActiveCursor]);

  const fields = useMemo(() => collection.schema.fields ?? [], [collection]);
  const textFields = useMemo(
    () => fields.filter((f) => (f.type === 'text' || f.type === 'string') && f.indexed !== false),
    [fields],
  );
  const sortableFields = useMemo(
    () => fields.filter((f) => analyticsKindForField(f) !== null),
    [fields],
  );
  const hasReferences = (collection.schema.references?.length ?? 0) > 0;

  const defaultColumns = useMemo(() => {
    const nonVec = fields.filter((f) => f.type !== 'vector');
    const picked: CollectionField[] = [];
    const firstText = nonVec.find((f) => f.type === 'text');
    if (firstText) picked.push(firstText);
    for (const f of nonVec) {
      if (picked.length >= 3) break;
      if (picked.some((p) => p.name === f.name)) continue;
      if (f.type === 'text' && picked.length >= 1 && nonVec.some((x) => x.type !== 'text')) continue;
      picked.push(f);
    }
    for (const f of nonVec) {
      if (picked.length >= 3) break;
      if (!picked.some((p) => p.name === f.name)) picked.push(f);
    }
    return picked;
  }, [fields]);

  const visibleColumns = useMemo(() => {
    if (!customColNames) return defaultColumns;
    return fields.filter((f) => customColNames.includes(f.name));
  }, [customColNames, defaultColumns, fields]);

  const toggleColumn = (name: string) => {
    const current = customColNames ?? defaultColumns.map((f) => f.name);
    const next = current.includes(name) ? current.filter((n) => n !== name) : [...current, name];
    setCustomColNames(next);
    try {
      localStorage.setItem(colStorageKey, JSON.stringify(next));
    } catch {
      // ignore
    }
  };

  const resetColumns = () => {
    setCustomColNames(null);
    try {
      localStorage.removeItem(colStorageKey);
    } catch {
      // ignore
    }
  };

  const buildPayload = useCallback(
    (includePageCursor: boolean): Record<string, unknown> => {
      const q = searchText.trim();
      let queryClause: unknown = undefined;
      if (q) {
        const makeClause = (f: CollectionField) => buildTextClause(f.name, f.type, matchMode, q);
        if (textFields.length === 1) queryClause = makeClause(textFields[0]);
        else if (textFields.length > 1) queryClause = { or: textFields.map(makeClause) };
      }

      const filterClauses: Record<string, unknown>[] = [];
      for (const rule of filters) {
        const fdef = fields.find((f) => f.name === rule.field);
        const node = buildFilterNode(rule, fdef);
        if (node) filterClauses.push(node);
      }

      const payload: Record<string, unknown> = {
        kinds: [collection.kind],
        query: queryClause ?? 'match_all',
        source: true,
        limit: pageSize,
      };

      if (filterClauses.length === 1) {
        payload.filter = filterClauses[0];
      } else if (filterClauses.length > 1) {
        payload.filter = { and: filterClauses };
      }

      if (similarity) {
        payload.retrieve = {
          vector: {
            field: similarity.field,
            nearest: { dense: similarity.vector },
          },
        };
      }

      if (sortSpec && !similarity) {
        const { fieldName, dir } = splitSortSpec(sortSpec);
        const fdef = fields.find((f) => f.name === fieldName);
        if (fdef && analyticsKindForField(fdef) !== null) {
          const order = dir;
          const by: Record<string, unknown> = { field: fdef.name };
          if (fdef.multi_valued) by.selector = order === 'desc' ? 'max' : 'min';
          payload.sort = [{ by, order }];
        }
      }

      if (includePageCursor && !similarity) {
        payload.page = { lifetime_ms: CURSOR_LIFETIME_MS };
      }

      return payload;
    },
    [collection.kind, searchText, textFields, matchMode, filters, fields, pageSize, similarity, sortSpec],
  );

  const runSearch = useCallback(async () => {
    for (const rule of filters) {
      const fdef = fields.find((f) => f.name === rule.field);
      const vErr = validateFilterRule(rule, fdef);
      if (vErr) {
        setError(vErr);
        return;
      }
    }
    const payload = buildPayload(true);
    const reqId = ++reqSeqRef.current;
    closeActiveCursor();
    setLoading(true);
    setError(null);
    const startedAt = Date.now();
    const t0 = performance.now();
    try {
      const res = await apiRequest<SearchResult>('POST', '/v1/search', payload, { lossless: true });
      const nextCursor = res.page?.cursor;
      const expiresAt = startedAt + CURSOR_LIFETIME_MS - CURSOR_CLOSE_SAFETY_MARGIN_MS;
      if (!mountedRef.current || reqId !== reqSeqRef.current) {
        if (Date.now() < expiresAt) closeCursor(nextCursor);
        return;
      }
      setTookMs(performance.now() - t0);
      setTotalCount(res.count);
      const rel = res.total_relation ?? 'eq';
      setTotalRelation(rel);
      // Release snapshot cursors immediately when page 1 already contains all results
      // (including empty collections) so idle views never leak or close expired cursors.
      const hasMore = Boolean(
        nextCursor &&
          res.page?.sequence !== undefined &&
          res.hits.length >= pageSize &&
          (rel === 'gte' || res.hits.length < res.count),
      );
      if (hasMore && nextCursor) {
        activeCursorRef.current = nextCursor;
        activeCursorExpiresAtRef.current = expiresAt;
        setPages([{ hits: res.hits, cursor: nextCursor, sequence: res.page?.sequence }]);
      } else {
        if (nextCursor && Date.now() < expiresAt) closeCursor(nextCursor);
        activeCursorRef.current = null;
        activeCursorExpiresAtRef.current = 0;
        setPages([{ hits: res.hits, cursor: undefined, sequence: undefined }]);
      }
      setPageIndex(0);
    } catch (err) {
      if (!mountedRef.current || reqId !== reqSeqRef.current) return;
      setError(err instanceof ApiError ? `${err.code}${err.detail ? `: ${err.detail}` : ''}` : 'Search failed');
      setPages([]);
      setPageIndex(0);
      setTotalCount(0);
    } finally {
      if (mountedRef.current && reqId === reqSeqRef.current) setLoading(false);
    }
  }, [buildPayload, closeActiveCursor, closeCursor, fields, filters, pageSize]);

  const runSearchRef = useRef(runSearch);
  runSearchRef.current = runSearch;

  useEffect(() => {
    void runSearchRef.current();
  }, [collection.kind, sortSpec, pageSize, similarity, reloadToken]);

  useEffect(() => {
    if (!didMountFilterRef.current) {
      didMountFilterRef.current = true;
      return;
    }
    if (debounceRef.current) clearTimeout(debounceRef.current);
    debounceRef.current = setTimeout(() => {
      void runSearchRef.current();
    }, 240);
    return () => {
      if (debounceRef.current) clearTimeout(debounceRef.current);
    };
  }, [searchText, matchMode, filters]);

  const currentPage = pages[pageIndex];
  const rows = currentPage?.hits ?? [];
  const rowKeys = useMemo(() => rows.map(hitKeyString), [rows]);
  const selectedSet = useMemo(() => new Set(selectedKeys), [selectedKeys]);
  const allRowsSelected = rowKeys.length > 0 && rowKeys.every((k) => selectedSet.has(k));

  useEffect(() => {
    setSelectedKeys([]);
  }, [collection.kind, pageIndex, reloadToken, pages]);

  const toggleSelectKey = (k: string) => {
    setSelectedKeys((prev) => (prev.includes(k) ? prev.filter((x) => x !== k) : [...prev, k]));
  };

  const toggleSelectAll = () => {
    if (allRowsSelected) setSelectedKeys([]);
    else setSelectedKeys(rowKeys);
  };

  const confirmBulkDelete = async () => {
    if (!onBulkDelete || selectedKeys.length === 0) return;
    setBulkDeleting(true);
    setBulkDelErr(null);
    try {
      await onBulkDelete(selectedKeys);
      setSelectedKeys([]);
      setBulkDelOpen(false);
    } catch (err) {
      setBulkDelErr(err instanceof Error ? err.message : 'Bulk delete failed');
    } finally {
      setBulkDeleting(false);
    }
  };
  const hasNextPage = Boolean(
    pageIndex < pages.length - 1 ||
      (currentPage?.cursor &&
        currentPage.sequence !== undefined &&
        rows.length >= pageSize &&
        (totalRelation === 'gte' || (pageIndex + 1) * pageSize < totalCount)),
  );

  const goNextPage = async () => {
    if (pageIndex < pages.length - 1) {
      setPageIndex(pageIndex + 1);
      return;
    }
    if (!currentPage?.cursor || currentPage.sequence === undefined) return;
    const reqCursor = currentPage.cursor;
    const reqCursorExpiresAt = activeCursorExpiresAtRef.current;
    const reqId = ++reqSeqRef.current;
    setLoading(true);
    setError(null);
    const t0 = performance.now();
    try {
      const res = await apiRequest<SearchResult>(
        'POST',
        '/v1/pages/next',
        {
          cursor: reqCursor,
          sequence: currentPage.sequence + 1,
          size: pageSize,
        },
        { lossless: true },
      );
      const nextCursor = res.page?.cursor;
      if (!mountedRef.current || reqId !== reqSeqRef.current) {
        if (nextCursor && nextCursor !== reqCursor && nextCursor !== activeCursorRef.current && Date.now() < reqCursorExpiresAt) {
          closeCursor(nextCursor);
        }
        return;
      }
      setTookMs(performance.now() - t0);
      if (res.hits.length === 0) {
        closeActiveCursor();
        setPages((prev) => prev.map((p, idx) => (idx === pageIndex ? { ...p, cursor: undefined, sequence: undefined } : p)));
        return;
      }
      const nextPageIdx = pageIndex + 1;
      const hasMore = Boolean(
        nextCursor &&
          res.page?.sequence !== undefined &&
          res.hits.length >= pageSize &&
          (totalRelation === 'gte' || (nextPageIdx + 1) * pageSize < totalCount),
      );
      if (hasMore && nextCursor) {
        // Server keeps the original cursor TTL from creation time (`page_store.zig`).
        activeCursorRef.current = nextCursor;
        setPages((prev) => [...prev, { hits: res.hits, cursor: nextCursor, sequence: res.page?.sequence }]);
      } else {
        closeActiveCursor();
        setPages((prev) => [...prev, { hits: res.hits, cursor: undefined, sequence: undefined }]);
      }
      setPageIndex(nextPageIdx);
    } catch (err) {
      if (!mountedRef.current || reqId !== reqSeqRef.current) return;
      if (err instanceof ApiError && err.status === 410) {
        activeCursorRef.current = null;
        activeCursorExpiresAtRef.current = 0;
      }
      setError(err instanceof ApiError ? `${err.code}${err.detail ? `: ${err.detail}` : ''}` : 'Next page failed');
    } finally {
      if (mountedRef.current && reqId === reqSeqRef.current) setLoading(false);
    }
  };

  const addFilter = () => {
    const first = fields[0];
    if (!first) return;
    setFilters((prev) => [
      ...prev,
      {
        id: `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        field: first.name,
        op: defaultOpForField(first),
        value: '',
        min: '',
        max: '',
      },
    ]);
  };

  const overflowItems = useMemo<MenuAction[]>(() => {
    const list: MenuAction[] = [
      {
        id: 'show-dsl',
        label: 'Open in Console (DSL)',
        icon: <Code2 size={13} />,
        onSelect: () => onShowDsl(stringifyJsonLossless(buildPayload(false), 2)),
      },
      {
        id: 'refresh',
        label: 'Refresh',
        icon: <RefreshCw size={13} />,
        onSelect: () => void runSearch(),
      },
    ];
    if (canWrite) {
      list.push({
        id: 'bulk-import',
        label: 'Bulk Import (CSV / TSV / JSONL)',
        icon: <Upload size={13} />,
        dividerBefore: true,
        onSelect: onOpenBulkImport,
      });
    }
    list.push(
      {
        id: 'export-json',
        label: 'Export JSON',
        icon: <Download size={13} />,
        dividerBefore: !canWrite,
        disabled: rows.length === 0,
        onSelect: () => {
          const data = rows.map((h) => ({ _key: hitKeyString(h), score: h.score, ...(h._source ?? {}) }));
          downloadBlob(`${collection.kind}-page${pageIndex + 1}.json`, stringifyJsonLossless(data, 2), 'application/json');
        },
      },
      {
        id: 'export-csv',
        label: 'Export CSV',
        icon: <Download size={13} />,
        disabled: rows.length === 0,
        onSelect: () => {
          const cols = ['_key', ...fields.map((f) => f.name)];
          const lines = [cols.map(escapeCsvCell).join(',')];
          for (const h of rows) {
            const srcFields = (h._source?.fields ?? {}) as Record<string, unknown>;
            lines.push([hitKeyString(h), ...fields.map((f) => srcFields[f.name])].map(escapeCsvCell).join(','));
          }
          downloadBlob(`${collection.kind}-page${pageIndex + 1}.csv`, lines.join('\n'), 'text/csv;charset=utf-8');
        },
      },
    );
    return list;
  }, [buildPayload, canWrite, collection.kind, fields, onOpenBulkImport, onShowDsl, pageIndex, rows, runSearch]);

  return (
    <div className="panel">
      {/* Clean 4-item Toolbar: Search | Filter | Sort | Overflow */}
      <div className="panel-head" style={{ gap: 10 }}>
        <form
          className="row"
          style={{ flex: 1, minWidth: 240, gap: 6 }}
          onSubmit={(e) => {
            e.preventDefault();
            void runSearch();
          }}
        >
          <div style={{ position: 'relative', flex: 1, maxWidth: 420 }}>
            <Search size={13} className="muted" style={{ position: 'absolute', left: 10, top: 9 }} />
            <input
              id="pg-search"
              name="pg_search"
              aria-label={`Search ${collection.kind}`}
              placeholder={textFields.length > 0 ? `Search ${collection.kind}…` : 'No searchable text fields'}
              disabled={textFields.length === 0}
              style={{ paddingLeft: 30 }}
              value={searchText}
              onChange={(e) => setSearchText(e.target.value)}
            />
          </div>
          {searchText.trim().length > 0 && (
            <select
              id="pg-match-mode"
              name="match_mode"
              aria-label="Match mode"
              value={matchMode}
              onChange={(e) => setMatchMode(e.target.value as 'prefix' | 'term' | 'fuzzy')}
              style={{ width: 92 }}
            >
              <option value="prefix">Prefix</option>
              <option value="term">Exact</option>
              <option value="fuzzy">Fuzzy</option>
            </select>
          )}
        </form>

        <div className="row" style={{ gap: 8 }}>
          <button type="button" className="btn btn-sm" onClick={addFilter} disabled={fields.length === 0}>
            <Filter size={12} /> Filter{filters.length > 0 ? ` (${filters.length})` : ''}
          </button>

          {sortableFields.length > 0 && (
            <select
              id="pg-sort"
              name="sort_spec"
              aria-label="Sort results"
              value={sortSpec}
              disabled={similarity !== null}
              onChange={(e) => setSortSpec(e.target.value)}
              style={{ width: 145 }}
            >
              <option value="">Sort: Relevance</option>
              {sortableFields.map((f) => (
                <React.Fragment key={f.name}>
                  <option value={`${f.name}:desc`}>{f.name} ↓</option>
                  <option value={`${f.name}:asc`}>{f.name} ↑</option>
                </React.Fragment>
              ))}
            </select>
          )}

          {fields.length > 0 && (
            <div ref={colPickerRef} className="menu-wrap">
              <button
                type="button"
                className={`btn btn-sm ${colPickerOpen ? 'btn-primary' : ''}`}
                aria-haspopup="menu"
                aria-expanded={colPickerOpen}
                aria-label="Choose table columns"
                onClick={() => setColPickerOpen((o) => !o)}
              >
                <Columns3 size={12} /> Columns
              </button>
              {colPickerOpen && (
                <div className="menu-popover right col-picker-pop" role="menu">
                  <div className="col-picker-head">
                    <span className="kpi-label">Visible Fields</span>
                    {customColNames && (
                      <button type="button" className="btn btn-ghost btn-sm" style={{ padding: '1px 6px', fontSize: 11 }} onClick={resetColumns}>
                        Reset
                      </button>
                    )}
                  </div>
                  {fields.map((f) => {
                    const checked = visibleColumns.some((c) => c.name === f.name);
                    return (
                      <label key={f.name} htmlFor={`pg-col-${f.name}`} className="col-picker-row">
                        <input
                          id={`pg-col-${f.name}`}
                          name={`col_${f.name}`}
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleColumn(f.name)}
                        />
                        <span className="mono">{f.name}</span>
                        <span className="muted mono" style={{ marginLeft: 'auto', fontSize: 10.5 }}>{f.type}</span>
                      </label>
                    );
                  })}
                </div>
              )}
            </div>
          )}

          <DropdownMenu items={overflowItems} triggerLabel="Document actions" />
        </div>
      </div>

      {/* Filter Strip (only visible when filters exist) */}
      {filters.length > 0 && (
        <div className="pg-filter-strip">
          {filters.map((rule, rIdx) => {
            const fdef = fields.find((f) => f.name === rule.field);
            const isNum = fdef ? isNumericFieldType(fdef.type) : false;
            const isBool = fdef?.type === 'boolean';
            const isText = fdef ? isTextFieldType(fdef.type) : false;
            const isIp = fdef?.type === 'ip';
            return (
              <div key={rule.id} className="pg-filter-row">
                <select
                  id={`pg-f-field-${rIdx}`}
                  name={`filter_field_${rIdx}`}
                  aria-label="Filter field"
                  className="mono"
                  value={rule.field}
                  style={{ width: 126 }}
                  onChange={(e) => {
                    const nextF = fields.find((x) => x.name === e.target.value);
                    setFilters((prev) =>
                      prev.map((x) =>
                        x.id === rule.id
                          ? { ...x, field: e.target.value, op: defaultOpForField(nextF), value: '', min: '', max: '' }
                          : x,
                      ),
                    );
                  }}
                >
                  {fields.map((f) => (
                    <option key={f.name} value={f.name}>{f.name}</option>
                  ))}
                </select>

                <select
                  id={`pg-f-op-${rIdx}`}
                  name={`filter_op_${rIdx}`}
                  aria-label="Filter operator"
                  value={rule.op}
                  style={{ width: 105 }}
                  onChange={(e) =>
                    setFilters((prev) => prev.map((x) => (x.id === rule.id ? { ...x, op: e.target.value as FilterOp } : x)))
                  }
                >
                  {isNum && <option value="range">range</option>}
                  {isBool && (
                    <>
                      <option value="bool_true">is true</option>
                      <option value="bool_false">is false</option>
                    </>
                  )}
                  {isText && (
                    <>
                      <option value="prefix">starts with</option>
                      <option value="term">equals</option>
                      <option value="fuzzy">fuzzy</option>
                    </>
                  )}
                  {isIp && <option value="term">equals</option>}
                  <option value="exists">exists</option>
                </select>

                {rule.op === 'range' && (
                  <>
                    <input
                      id={`pg-f-min-${rIdx}`}
                      name={`filter_min_${rIdx}`}
                      aria-label="Minimum"
                      className="mono"
                      placeholder="min"
                      style={{ width: 84 }}
                      value={rule.min}
                      onChange={(e) =>
                        setFilters((prev) => prev.map((x) => (x.id === rule.id ? { ...x, min: e.target.value } : x)))
                      }
                    />
                    <span className="muted">–</span>
                    <input
                      id={`pg-f-max-${rIdx}`}
                      name={`filter_max_${rIdx}`}
                      aria-label="Maximum"
                      className="mono"
                      placeholder="max"
                      style={{ width: 84 }}
                      value={rule.max}
                      onChange={(e) =>
                        setFilters((prev) => prev.map((x) => (x.id === rule.id ? { ...x, max: e.target.value } : x)))
                      }
                    />
                  </>
                )}

                {(rule.op === 'prefix' || rule.op === 'term' || rule.op === 'fuzzy') && (
                  <input
                    id={`pg-f-val-${rIdx}`}
                    name={`filter_val_${rIdx}`}
                    aria-label="Filter value"
                    placeholder="value…"
                    style={{ width: 150 }}
                    value={rule.value}
                    onChange={(e) =>
                      setFilters((prev) => prev.map((x) => (x.id === rule.id ? { ...x, value: e.target.value } : x)))
                    }
                  />
                )}

                <button
                  type="button"
                  className="btn btn-ghost btn-icon"
                  aria-label="Remove filter"
                  onClick={() => setFilters((prev) => prev.filter((x) => x.id !== rule.id))}
                >
                  <X size={13} />
                </button>
              </div>
            );
          })}
        </div>
      )}

      {/* Vector Find-Similar Banner */}
      {similarity && (
        <div className="ops-hint-banner" style={{ borderRadius: 0, borderLeft: 'none', borderRight: 'none', justifyContent: 'space-between' }}>
          <span className="row" style={{ gap: 6 }}>
            <Sparkles size={14} />
            <span>
              Nearest vectors to <code className="mono">{similarity.sourceKey}</code> ({similarity.field})
            </span>
          </span>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => {
              setSimilarity(null);
              onClearExternalSimilarity?.();
            }}
          >
            <X size={12} /> Clear
          </button>
        </div>
      )}

      {error && (
        <div className="alert alert-error" style={{ margin: 12 }}>
          <span>{error}</span>
          <button type="button" className="alert-dismiss" onClick={() => setError(null)} aria-label="Dismiss">
            <X size={14} />
          </button>
        </div>
      )}

      {/* Contextual Bulk Action Bar (visible only when rows are selected) */}
      {canDelete && onBulkDelete && selectedKeys.length > 0 && (
        <div className="bulk-select-bar">
          <span className="row tabular" style={{ gap: 8 }}>
            <strong>{selectedKeys.length} selected</strong>
            <button type="button" className="btn btn-ghost btn-sm" onClick={() => setSelectedKeys([])}>
              Clear
            </button>
          </span>
          <button
            type="button"
            className="btn btn-danger btn-sm"
            onClick={() => {
              setBulkDelErr(null);
              setBulkDelOpen(true);
            }}
          >
            <Trash2 size={12} /> Delete {selectedKeys.length}
          </button>
        </div>
      )}

      {/* Spacious 4-5 Column Document Table (Click row -> Slide-over Inspector) */}
      {loading && rows.length === 0 ? (
        <div className="empty-state">Loading…</div>
      ) : rows.length === 0 ? (
        <div className="empty-state">
          <strong>No documents</strong>
          {canWrite && !searchText && filters.length === 0 && (
            <div className="row" style={{ justifyContent: 'center', marginTop: 12, gap: 8 }}>
              <button type="button" className="btn btn-primary btn-sm" onClick={onOpenNewDoc}>
                <Plus size={12} /> New Document
              </button>
              <button type="button" className="btn btn-sm" onClick={onOpenBulkImport}>
                <Upload size={12} /> Bulk Import
              </button>
            </div>
          )}
        </div>
      ) : (
        <div className="table-wrap">
          <table className="data-table spacious-table">
            <thead>
              <tr>
                {canDelete && onBulkDelete && (
                  <th style={{ width: 34, paddingRight: 0 }}>
                    <input
                      id="pg-select-all"
                      name="select_all_rows"
                      type="checkbox"
                      aria-label="Select all documents on page"
                      checked={allRowsSelected}
                      onChange={toggleSelectAll}
                    />
                  </th>
                )}
                <th style={{ width: 120 }}>Key</th>
                {similarity && <th style={{ width: 92 }}>Score</th>}
                {visibleColumns.map((f) => (
                  <th key={f.name}>{f.name}</th>
                ))}
                {hasReferences && <th>References</th>}
              </tr>
            </thead>
            <tbody>
              {rows.map((hit) => {
                const keyStr = hitKeyString(hit);
                const targetKind = hit.kind ?? collection.kind;
                const srcFields = (hit._source?.fields ?? {}) as Record<string, unknown>;
                const srcRefs = (hit._source?.references ?? {}) as Record<string, Array<{ kind: string; key: string }>>;
                const refEntries = Object.entries(srcRefs);
                const isChecked = selectedSet.has(keyStr);

                return (
                  <tr
                    key={`${targetKind}:${keyStr}`}
                    className="clickable"
                    style={
                      isChecked || similarity?.sourceKey === keyStr
                        ? { background: 'var(--accent-soft)' }
                        : undefined
                    }
                    onClick={() => onInspectDoc({ kind: targetKind, key: keyStr })}
                  >
                    {canDelete && onBulkDelete && (
                      <td style={{ paddingRight: 0 }} onClick={(e) => e.stopPropagation()}>
                        <input
                          id={`pg-sel-${keyStr}`}
                          name={`sel_${keyStr}`}
                          type="checkbox"
                          aria-label={`Select ${keyStr}`}
                          checked={isChecked}
                          onChange={() => toggleSelectKey(keyStr)}
                        />
                      </td>
                    )}
                    <td className="mono nowrap" style={{ fontWeight: 600, color: 'var(--accent)' }}>
                      {keyStr}
                    </td>
                    {similarity && (
                      <td className="mono tabular nowrap">
                        <span className="badge badge-blue">{Number(hit.score).toFixed(4)}</span>
                      </td>
                    )}
                    {visibleColumns.map((f) => {
                      const val = srcFields[f.name];
                      if (val === undefined || val === null) {
                        return <td key={f.name} className="muted">—</td>;
                      }
                      if (typeof val === 'boolean') {
                        return (
                          <td key={f.name}>
                            <span className={`badge ${val ? 'badge-green' : ''}`}>{String(val)}</span>
                          </td>
                        );
                      }
                      if (Array.isArray(val) && f.type === 'vector') {
                        return (
                          <td key={f.name}>
                            <span className="vec-chip">[{val.length}-d]</span>
                          </td>
                        );
                      }
                      const str = typeof val === 'object' ? stringifyJsonLossless(val) : String(val);
                      return (
                        <td
                          key={f.name}
                          className={isNumericFieldType(f.type) ? 'tabular mono nowrap' : undefined}
                          style={
                            f.type === 'text'
                              ? { maxWidth: 420, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }
                              : undefined
                          }
                          title={str}
                        >
                          {str}
                        </td>
                      );
                    })}
                    {hasReferences && (
                      <td>
                        {refEntries.length === 0 ? (
                          <span className="muted">—</span>
                        ) : (
                          <div className="row" style={{ gap: 4, flexWrap: 'wrap' }}>
                            {refEntries.map(([rName, targets]) =>
                              targets.slice(0, 2).map((t, idx) => (
                                <button
                                  key={`${rName}:${t.kind}:${t.key}:${idx}`}
                                  type="button"
                                  className="ref-link-chip"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    onInspectDoc({ kind: t.kind, key: t.key });
                                  }}
                                >
                                  <Link2 size={10} /> {t.key}
                                </button>
                              )),
                            )}
                          </div>
                        )}
                      </td>
                    )}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {/* Minimal Pagination Footer */}
      <div className="pg-footer">
        <div className="muted mono tabular" style={{ fontSize: 11.5 }}>
          {rows.length === 0 ? 0 : pageIndex * pageSize + 1}–{pageIndex * pageSize + rows.length} of{' '}
          <strong>{totalCount.toLocaleString()}</strong>
          {totalRelation === 'gte' ? '+' : ''}
          {tookMs !== null ? ` · ${tookMs.toFixed(1)} ms` : ''}
        </div>
        <div className="row" style={{ gap: 6 }}>
          <select
            id="pg-rows-per-page"
            name="page_size"
            aria-label="Rows per page"
            value={pageSize}
            onChange={(e) => {
              setPageIndex(0);
              setPageSize(Number(e.target.value));
            }}
            style={{ width: 64, padding: '2px 6px' }}
          >
            <option value={10}>10</option>
            <option value={20}>20</option>
            <option value={50}>50</option>
          </select>
          <button
            type="button"
            className="btn btn-sm"
            aria-label="Previous page"
            disabled={pageIndex === 0 || loading}
            onClick={() => setPageIndex((i) => Math.max(0, i - 1))}
          >
            <ChevronLeft size={13} />
          </button>
          <span className="mono muted tabular" style={{ fontSize: 11.5 }}>{pageIndex + 1}</span>
          <button
            type="button"
            className="btn btn-sm"
            aria-label="Next page"
            disabled={!hasNextPage || loading}
            onClick={() => void goNextPage()}
          >
            <ChevronRight size={13} />
          </button>
        </div>
      </div>

      <ConfirmDialog
        open={bulkDelOpen}
        title={`Delete ${selectedKeys.length} Document${selectedKeys.length === 1 ? '' : 's'}`}
        description={
          <>
            Permanently delete <strong>{selectedKeys.length}</strong> selected document{selectedKeys.length === 1 ? '' : 's'} from{' '}
            <strong className="mono">{collection.kind}</strong>?
          </>
        }
        confirmLabel={`Delete ${selectedKeys.length}`}
        busy={bulkDeleting}
        error={bulkDelErr}
        onConfirm={confirmBulkDelete}
        onCancel={() => setBulkDelOpen(false)}
      />
    </div>
  );
};
