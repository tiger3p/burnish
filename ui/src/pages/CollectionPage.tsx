import React, { useEffect, useMemo, useState } from 'react';
import {
  Plus,
  Table2,
  FileCode2,
  FlaskConical,
  Pencil,
  Trash2,
  Upload,
  Play,
  ChevronDown,
  ChevronRight,
} from 'lucide-react';
import {
  ApiError,
  apiRequest,
  hasUnsafeIntegerToken,
  parseExactInt64,
  parseJsonLossless,
  stringifyJsonLossless,
} from '../api/client';
import type { CollectionInfo } from '../api/types';
import { useAuth } from '../auth/AuthContext';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { Drawer } from '../components/Drawer';
import { DropdownMenu, type MenuAction } from '../components/DropdownMenu';
import { SchemaEditorDrawer } from '../components/SchemaEditorDrawer';
import { useToast } from '../components/ToastContext';
import { AnalyzerPanel } from '../components/workbench/AnalyzerPanel';
import { BulkImportDrawer } from '../components/workbench/BulkImportDrawer';
import { DocPreviewDrawer, type DocTarget } from '../components/workbench/DocPreviewDrawer';
import { SearchPlayground, type SimilaritySeed } from '../components/workbench/SearchPlayground';

export type CollectionTab = 'documents' | 'schema' | 'analyzer';

interface CollectionPageProps {
  kind: string;
  initialTab?: string;
  collections: CollectionInfo[];
  loadingCollections?: boolean;
  onTabChange: (tab: CollectionTab) => void;
  onCollectionsChanged: () => void;
  onDropped: () => void;
  onShowDsl: (kind: string, dsl: string) => void;
  onRunJoin?: (sourceKind: string, refField: string, targetKind: string) => void;
}

function parseIntArrayExact(raw: string, kind: 'u64' | 'i64'): bigint[] {
  const trimmed = raw.trim();
  if (!trimmed.startsWith('[') || !trimmed.endsWith(']')) {
    throw new Error(`Expected JSON array of ${kind} integers.`);
  }
  const inner = trimmed.slice(1, -1).trim();
  if (!inner) return [];
  return inner.split(',').map((part) => {
    const v = parseExactInt64(part, kind);
    if (v === null) throw new Error(`Invalid ${kind} integer "${part.trim()}".`);
    return v;
  });
}

function parseScalarForType(type: string, raw: string): unknown {
  if (type === 'u64' || type === 'i64') {
    const v = parseExactInt64(raw, type);
    if (v === null) throw new Error(`Invalid ${type} integer "${raw}".`);
    return v;
  }
  if (type === 'f64' || type === 'f32') {
    const n = Number(raw);
    if (!Number.isFinite(n)) throw new Error(`Invalid ${type} number "${raw}".`);
    return n;
  }
  if (type === 'boolean') return raw === 'true';
  if (type === 'u64_point') return parseIntArrayExact(raw, 'u64');
  if (type === 'i64_point') return parseIntArrayExact(raw, 'i64');
  if (type === 'json') {
    return parseJsonLossless(raw);
  }
  if (
    type === 'vector' ||
    type === 'geo_point' ||
    type === 'geo_shape' ||
    type === 'point'
  ) {
    return JSON.parse(raw);
  }
  return raw;
}

export const CollectionPage: React.FC<CollectionPageProps> = ({
  kind,
  initialTab,
  collections,
  loadingCollections = false,
  onTabChange,
  onCollectionsChanged,
  onDropped,
  onShowDsl,
  onRunJoin,
}) => {
  const { hasClusterPerm, hasKindAction } = useAuth();
  const toast = useToast();
  const canManageSchema = hasClusterPerm('schema.manage');

  const canReadData = useMemo(() => hasKindAction(kind, 'read'), [hasKindAction, kind]);
  const canWrite = useMemo(() => hasKindAction(kind, 'write'), [hasKindAction, kind]);
  const canDelete = useMemo(() => hasKindAction(kind, 'delete'), [hasKindAction, kind]);

  const resolveTab = (t?: string): CollectionTab => {
    if (t === 'schema') return 'schema';
    if (t === 'analyzer') return 'analyzer';
    return canReadData ? 'documents' : 'schema';
  };

  const [tab, setTab] = useState<CollectionTab>(resolveTab(initialTab));
  const [reloadToken, setReloadToken] = useState(0);
  const [analyzerFieldSeed, setAnalyzerFieldSeed] = useState<string | null>(null);
  const [showRawSchema, setShowRawSchema] = useState(false);

  // Drawers
  const [schemaOpen, setSchemaOpen] = useState(false);
  const [bulkOpen, setBulkOpen] = useState(false);
  const [previewTarget, setPreviewTarget] = useState<DocTarget | null>(null);
  const [similaritySeed, setSimilaritySeed] = useState<SimilaritySeed | null>(null);

  // Drop collection confirm
  const [dropOpen, setDropOpen] = useState(false);
  const [dropping, setDropping] = useState(false);
  const [dropErr, setDropErr] = useState<string | null>(null);

  // Delete document confirm
  const [deleteTarget, setDeleteTarget] = useState<{ kind: string; key: string } | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [deleteErr, setDeleteErr] = useState<string | null>(null);

  // Document editor drawer
  const [docDrawerOpen, setDocDrawerOpen] = useState(false);
  const [docDrawerMode, setDocDrawerMode] = useState<'create' | 'edit'>('create');
  const [docEditorTab, setDocEditorTab] = useState<'form' | 'json'>('form');
  const [docKind, setDocKind] = useState(kind);
  const [docKey, setDocKey] = useState('');
  const [docFieldValues, setDocFieldValues] = useState<Record<string, string>>({});
  const [docRefValues, setDocRefValues] = useState<Record<string, string>>({});
  const [docRawJson, setDocRawJson] = useState('');
  const [docSaving, setDocSaving] = useState(false);
  const [docErr, setDocErr] = useState<string | null>(null);

  useEffect(() => {
    setTab(resolveTab(initialTab));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialTab, kind]);

  useEffect(() => {
    setSimilaritySeed(null);
    setAnalyzerFieldSeed(null);
    setShowRawSchema(false);
  }, [kind]);

  const collection = useMemo(() => collections.find((c) => c.kind === kind) ?? null, [collections, kind]);
  const docCol = useMemo(() => collections.find((c) => c.kind === docKind) ?? null, [collections, docKind]);

  const switchTab = (next: CollectionTab) => {
    setTab(next);
    onTabChange(next);
  };

  const hydrateFormFromSource = (col: CollectionInfo | null, src: Record<string, unknown>) => {
    const fObj = (src.fields && typeof src.fields === 'object' ? src.fields : {}) as Record<string, unknown>;
    const rObj = (src.references && typeof src.references === 'object'
      ? src.references
      : {}) as Record<string, Array<{ kind: string; key: string }>>;

    const fVals: Record<string, string> = {};
    for (const f of col?.schema.fields ?? []) {
      const val = fObj[f.name];
      if (val === undefined || val === null) fVals[f.name] = '';
      else if (typeof val === 'object') fVals[f.name] = stringifyJsonLossless(val);
      else fVals[f.name] = String(val);
    }

    const rVals: Record<string, string> = {};
    for (const r of col?.schema.references ?? []) {
      const list = rObj[r.name] ?? [];
      rVals[r.name] = list.map((t) => (r.target_kind ? t.key : `${t.kind}/${t.key}`)).join(', ');
    }
    setDocFieldValues(fVals);
    setDocRefValues(rVals);
  };

  const openCreateDoc = () => {
    if (!collection) return;
    setDocDrawerMode('create');
    setDocEditorTab('form');
    setDocKind(collection.kind);
    setDocKey(`doc-${Math.floor(Math.random() * 9000) + 1000}`);
    const empty = { fields: {}, references: {} };
    hydrateFormFromSource(collection, empty);
    setDocRawJson(JSON.stringify(empty, null, 2));
    setDocErr(null);
    setDocDrawerOpen(true);
  };

  const openEditDoc = (targetKind: string, keyStr: string, src: Record<string, unknown>, rawSourceJson?: string) => {
    const targetCol = collections.find((c) => c.kind === targetKind) ?? null;
    const hasUnsafeInts = rawSourceJson ? hasUnsafeIntegerToken(rawSourceJson) : false;
    const useJson = !targetCol || hasUnsafeInts;
    setDocDrawerMode('edit');
    setDocEditorTab(useJson ? 'json' : 'form');
    setDocKind(targetKind);
    setDocKey(keyStr);
    hydrateFormFromSource(targetCol, src);
    setDocRawJson(rawSourceJson && hasUnsafeInts ? rawSourceJson : stringifyJsonLossless(src, 2));
    setDocErr(null);
    setDocDrawerOpen(true);
  };

  const buildDocPayloadFromForm = (): Record<string, unknown> => {
    const fieldsOut: Record<string, unknown> = {};
    for (const f of docCol?.schema.fields ?? []) {
      const raw = (docFieldValues[f.name] ?? '').trim();
      if (!raw) continue;
      if (f.multi_valued) {
        if (raw.startsWith('[')) {
          if (f.type === 'u64' || f.type === 'i64') {
            fieldsOut[f.name] = parseIntArrayExact(raw, f.type);
          } else {
            const arr: unknown = parseJsonLossless(raw);
            if (!Array.isArray(arr)) throw new Error(`Field "${f.name}" must be a JSON array.`);
            fieldsOut[f.name] = arr;
          }
        } else {
          fieldsOut[f.name] = raw.split(',').map((s) => s.trim()).filter(Boolean).map((item) => parseScalarForType(f.type, item));
        }
      } else {
        fieldsOut[f.name] = parseScalarForType(f.type, raw);
      }
    }

    const refsOut: Record<string, Array<{ kind: string; key: string }>> = {};
    for (const r of docCol?.schema.references ?? []) {
      const raw = (docRefValues[r.name] ?? '').trim();
      if (!raw) continue;
      const items = raw.split(',').map((s) => s.trim()).filter(Boolean).map((token) => {
        if (r.target_kind) return { kind: r.target_kind, key: token };
        const slash = token.indexOf('/');
        if (slash <= 0 || slash === token.length - 1) throw new Error(`Reference "${r.name}" requires "kind/key".`);
        return { kind: token.slice(0, slash), key: token.slice(slash + 1) };
      });
      if (items.length > 0) refsOut[r.name] = items;
    }

    const body: Record<string, unknown> = { fields: fieldsOut };
    if (Object.keys(refsOut).length > 0) body.references = refsOut;
    return body;
  };

  const switchDocEditorTab = (next: 'form' | 'json') => {
    if (next === docEditorTab) return;
    setDocErr(null);
    if (next === 'json') {
      try {
        setDocRawJson(stringifyJsonLossless(buildDocPayloadFromForm(), 2));
        setDocEditorTab('json');
      } catch (err) {
        setDocErr(err instanceof Error ? err.message : 'Invalid field value');
      }
    } else {
      if (!docCol) {
        setDocErr(`Schema for "${docKind}" is unavailable; edit in Raw JSON to avoid losing fields.`);
        return;
      }
      if (hasUnsafeIntegerToken(docRawJson)) {
        setDocErr('Document contains 64-bit integers beyond JS safe precision; keep editing in Raw JSON.');
        return;
      }
      try {
        const parsed: unknown = JSON.parse(docRawJson);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('JSON must be an object.');
        hydrateFormFromSource(docCol, parsed as Record<string, unknown>);
        setDocEditorTab('form');
      } catch (err) {
        setDocErr(err instanceof Error ? err.message : 'Invalid JSON');
      }
    }
  };

  const saveDocument = async () => {
    const trimmedKey = docKey.trim();
    if (!docKind || !trimmedKey) {
      setDocErr('Document key is required.');
      return;
    }
    setDocSaving(true);
    setDocErr(null);
    try {
      let bodyText: string;
      if (docEditorTab === 'json') {
        const parsed: unknown = JSON.parse(docRawJson);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          throw new Error('Document JSON must be an object.');
        }
        // Send raw JSON text verbatim so 64-bit integers never round through IEEE-754 Number.
        bodyText = docRawJson;
      } else {
        if (!docCol) throw new Error(`Schema for "${docKind}" is unavailable; use Raw JSON.`);
        bodyText = stringifyJsonLossless(buildDocPayloadFromForm());
      }
      await apiRequest('PUT', `/v1/entities/${encodeURIComponent(docKind)}/${encodeURIComponent(trimmedKey)}`, bodyText);
      setDocDrawerOpen(false);
      toast.success(`Saved ${docKind}/${trimmedKey}`);
      setReloadToken((n) => n + 1);
      onCollectionsChanged();
    } catch (err) {
      setDocErr(err instanceof ApiError ? `${err.code}${err.detail ? `: ${err.detail}` : ''}` : err instanceof Error ? err.message : 'Save failed');
    } finally {
      setDocSaving(false);
    }
  };

  const confirmDeleteDoc = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    setDeleteErr(null);
    try {
      await apiRequest('DELETE', `/v1/entities/${encodeURIComponent(deleteTarget.kind)}/${encodeURIComponent(deleteTarget.key)}`);
      const label = `${deleteTarget.kind}/${deleteTarget.key}`;
      setDeleteTarget(null);
      setPreviewTarget(null);
      toast.success(`Deleted ${label}`);
      setReloadToken((n) => n + 1);
      onCollectionsChanged();
    } catch (err) {
      setDeleteErr(err instanceof ApiError ? `${err.code}${err.detail ? `: ${err.detail}` : ''}` : 'Delete failed');
    } finally {
      setDeleting(false);
    }
  };

  const handleBulkDelete = async (keys: string[]) => {
    let deleted = 0;
    const failures: string[] = [];
    const batchSize = 5;
    for (let i = 0; i < keys.length; i += batchSize) {
      const slice = keys.slice(i, i + batchSize);
      const results = await Promise.allSettled(
        slice.map((k) => apiRequest('DELETE', `/v1/entities/${encodeURIComponent(kind)}/${encodeURIComponent(k)}`)),
      );
      results.forEach((r, idx) => {
        if (r.status === 'fulfilled') deleted += 1;
        else failures.push(slice[idx]);
      });
    }
    setReloadToken((n) => n + 1);
    onCollectionsChanged();
    if (failures.length > 0) {
      toast.error(`Deleted ${deleted}/${keys.length}; failed: ${failures.slice(0, 3).join(', ')}`);
      if (deleted === 0) throw new Error(`Failed to delete ${failures.length} document(s).`);
    } else {
      toast.success(`Deleted ${deleted} document${deleted === 1 ? '' : 's'}`);
    }
  };

  const confirmDropCollection = async () => {
    if (!collection) return;
    setDropping(true);
    setDropErr(null);
    try {
      await apiRequest('DELETE', `/v1/collections/${encodeURIComponent(collection.kind)}`);
      setDropOpen(false);
      onCollectionsChanged();
      onDropped();
    } catch (err) {
      setDropErr(err instanceof ApiError ? `${err.code}${err.detail ? `: ${err.detail}` : ''}` : 'Drop failed');
    } finally {
      setDropping(false);
    }
  };

  const headerMenuItems = useMemo<MenuAction[]>(() => {
    const list: MenuAction[] = [];
    if (canWrite || canDelete) {
      list.push({ id: 'bulk', label: 'Bulk Import', icon: <Upload size={13} />, onSelect: () => setBulkOpen(true) });
    }
    if (canManageSchema) {
      list.push({
        id: 'edit-schema',
        label: 'Edit Schema',
        icon: <Pencil size={13} />,
        onSelect: () => setSchemaOpen(true),
      });
      list.push({
        id: 'drop',
        label: 'Drop Collection…',
        icon: <Trash2 size={13} />,
        danger: true,
        dividerBefore: true,
        onSelect: () => {
          setDropErr(null);
          setDropOpen(true);
        },
      });
    }
    return list;
  }, [canManageSchema, canWrite, canDelete]);

  if (!collection) {
    return (
      <div className="panel">
        <div className="empty-state">
          {loadingCollections ? (
            <span className="muted">Loading collection…</span>
          ) : (
            <strong>Collection &ldquo;{kind}&rdquo; not found</strong>
          )}
        </div>
      </div>
    );
  }

  return (
    <div>
      <div className="page-header">
        <div className="row" style={{ gap: 10 }}>
          <h1 className="mono">{collection.kind}</h1>
          <span className="badge">v{collection.revision}</span>
          <span className="muted tabular" style={{ fontSize: 12.5 }}>
            {collection.shards.length} shards · {collection.total_docs.toLocaleString()} docs
          </span>
        </div>

        <div className="row" style={{ gap: 8 }}>
          {canWrite && (
            <button type="button" className="btn btn-primary btn-sm" onClick={openCreateDoc}>
              <Plus size={13} /> New Document
            </button>
          )}
          {tab === 'schema' && canManageSchema && (
            <button type="button" className="btn btn-primary btn-sm" onClick={() => setSchemaOpen(true)}>
              <Pencil size={12} /> Edit Schema
            </button>
          )}
          <DropdownMenu items={headerMenuItems} triggerLabel="Collection actions" />
        </div>
      </div>

      <div className="tabs">
        {canReadData && (
          <button type="button" className={`tab ${tab === 'documents' ? 'active' : ''}`} onClick={() => switchTab('documents')}>
            <Table2 size={13} /> Documents <span className="tab-count">{collection.total_docs}</span>
          </button>
        )}
        <button type="button" className={`tab ${tab === 'schema' ? 'active' : ''}`} onClick={() => switchTab('schema')}>
          <FileCode2 size={13} /> Schema <span className="tab-count">{collection.schema.fields?.length ?? 0}</span>
        </button>
        <button type="button" className={`tab ${tab === 'analyzer' ? 'active' : ''}`} onClick={() => switchTab('analyzer')}>
          <FlaskConical size={13} /> Analyzer
        </button>
      </div>

      {/* TAB 1: DOCUMENTS */}
      {tab === 'documents' && canReadData && (
        <SearchPlayground
          key={collection.kind}
          collection={collection}
          canWrite={canWrite}
          canDelete={canDelete}
          reloadToken={reloadToken}
          externalSimilarity={similaritySeed}
          onClearExternalSimilarity={() => setSimilaritySeed(null)}
          onInspectDoc={(t) => setPreviewTarget(t)}
          onShowDsl={(dsl) => onShowDsl(collection.kind, dsl)}
          onOpenBulkImport={() => setBulkOpen(true)}
          onOpenNewDoc={openCreateDoc}
          onBulkDelete={handleBulkDelete}
        />
      )}

      {/* TAB 2: SCHEMA */}
      {tab === 'schema' && (
        <div style={{ display: 'grid', gap: 16 }}>
          <div className="panel" style={{ marginBottom: 0 }}>
            <div className="panel-head">
              <h2>Fields ({collection.schema.fields?.length ?? 0})</h2>
              <span className="muted mono" style={{ fontSize: 11.5 }}>
                TTL {collection.default_ttl_ms}ms · {collection.fingerprint.slice(0, 12)}
              </span>
            </div>
            <div className="table-wrap">
              <table className="data-table spacious-table">
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Type</th>
                    <th>Analyzer / Vector</th>
                    <th>Flags</th>
                  </tr>
                </thead>
                <tbody>
                  {(collection.schema.fields ?? []).map((f) => (
                    <tr key={f.name}>
                      <td className="mono" style={{ fontWeight: 600 }}>{f.name}</td>
                      <td><span className="badge mono">{f.type}{f.multi_valued ? '[]' : ''}</span></td>
                      <td className="mono muted">
                        {f.type === 'text'
                          ? f.analyzer || 'default'
                          : f.type === 'vector'
                            ? `${f.vector_kind === 'sparse' ? 'sparse' : `${f.dimensions ?? '?'}d`} · ${f.metric ?? 'cosine'}`
                            : '—'}
                      </td>
                      <td>
                        <div className="row" style={{ gap: 6, justifyContent: 'space-between' }}>
                          <div className="row" style={{ gap: 4 }}>
                            {f.indexed !== false && <span className="badge">indexed</span>}
                            {f.stored !== false && <span className="badge">stored</span>}
                            {f.offsets && <span className="badge badge-green">offsets</span>}
                            {f.fast && <span className="badge">fast</span>}
                          </div>
                          {f.type === 'text' && f.indexed !== false && (
                            <button
                              type="button"
                              className="btn btn-ghost btn-sm"
                              style={{ padding: '2px 7px', fontSize: 11.5 }}
                              title={`Test "${f.name}" in Analyzer`}
                              onClick={() => {
                                setAnalyzerFieldSeed(f.name);
                                switchTab('analyzer');
                              }}
                            >
                              <FlaskConical size={11} /> Test
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {(collection.schema.references?.length ?? 0) > 0 && (
            <div className="panel" style={{ marginBottom: 0 }}>
              <div className="panel-head">
                <h2>References ({collection.schema.references?.length ?? 0})</h2>
              </div>
              <div className="table-wrap">
                <table className="data-table spacious-table">
                  <thead>
                    <tr>
                      <th>Field</th>
                      <th>Target</th>
                      {onRunJoin && <th style={{ textAlign: 'right' }}>Action</th>}
                    </tr>
                  </thead>
                  <tbody>
                    {(collection.schema.references ?? []).map((r) => (
                      <tr key={r.name}>
                        <td className="mono" style={{ fontWeight: 600 }}>{r.name}</td>
                        <td className="mono">{r.target_kind ?? '*'}</td>
                        {onRunJoin && (
                          <td style={{ textAlign: 'right' }}>
                            {r.target_kind && canReadData && hasKindAction(r.target_kind, 'read') && (
                              <button
                                type="button"
                                className="btn btn-sm"
                                onClick={() => onRunJoin(collection.kind, r.name, r.target_kind!)}
                              >
                                <Play size={11} /> Run Join
                              </button>
                            )}
                          </td>
                        )}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          <div>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              style={{ paddingLeft: 0 }}
              onClick={() => setShowRawSchema((v) => !v)}
            >
              {showRawSchema ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
              Raw Schema JSON
            </button>
            {showRawSchema && (
              <pre className="code-box" style={{ marginTop: 6, maxHeight: 320 }}>
                {JSON.stringify(collection.schema, null, 2)}
              </pre>
            )}
          </div>
        </div>
      )}

      {/* TAB 3: LIVE ANALYZER */}
      {tab === 'analyzer' && <AnalyzerPanel collection={collection} initialField={analyzerFieldSeed} />}

      {/* Drawers & Dialogs */}
      <SchemaEditorDrawer
        open={schemaOpen}
        mode="edit"
        collection={collection}
        existingKinds={collections.map((c) => c.kind)}
        onClose={() => setSchemaOpen(false)}
        onSaved={(_savedKind, msg) => {
          toast.success(msg);
          onCollectionsChanged();
        }}
      />

      <BulkImportDrawer
        open={bulkOpen}
        collection={collection}
        onClose={() => setBulkOpen(false)}
        onImported={(msg) => {
          toast.success(msg);
          setReloadToken((n) => n + 1);
          onCollectionsChanged();
        }}
      />

      <DocPreviewDrawer
        target={previewTarget}
        onClose={() => setPreviewTarget(null)}
        canEditKind={(k) => hasKindAction(k, 'write')}
        canDeleteKind={(k) => hasKindAction(k, 'delete')}
        onEdit={openEditDoc}
        onDelete={(k, id) => {
          setDeleteErr(null);
          setDeleteTarget({ kind: k, key: id });
        }}
        onFindSimilar={(targetKind, keyStr, field, vec) => {
          if (targetKind === collection.kind) {
            setSimilaritySeed({ sourceKey: keyStr, field, vector: vec });
            switchTab('documents');
          } else {
            onShowDsl(
              targetKind,
              JSON.stringify(
                { kinds: [targetKind], retrieve: { vector: { field, nearest: { dense: vec } } }, source: true, limit: 10 },
                null,
                2,
              ),
            );
          }
        }}
      />

      {/* Document Create / Edit Drawer */}
      <Drawer
        open={docDrawerOpen}
        width={540}
        title={docDrawerMode === 'create' ? `New ${docKind}` : `Edit ${docKind}/${docKey}`}
        onClose={() => {
          if (!docSaving) setDocDrawerOpen(false);
        }}
        footer={
          <>
            <button type="button" className="btn" disabled={docSaving} onClick={() => setDocDrawerOpen(false)}>Cancel</button>
            <button type="button" className="btn btn-primary" disabled={docSaving} onClick={() => void saveDocument()}>
              {docSaving ? 'Saving…' : 'Save'}
            </button>
          </>
        }
      >
        <div className="row" style={{ justifyContent: 'space-between', marginBottom: 14 }}>
          <div className="segmented">
            <button type="button" className={docEditorTab === 'form' ? 'active' : ''} disabled={!docCol} onClick={() => switchDocEditorTab('form')}>Form</button>
            <button type="button" className={docEditorTab === 'json' ? 'active' : ''} onClick={() => switchDocEditorTab('json')}>JSON</button>
          </div>
          <span className="badge mono">{docKind}</span>
        </div>

        {docErr && <div className="alert alert-error">{docErr}</div>}

        <div className="field">
          <label htmlFor="doc-key-input">Key</label>
          <input id="doc-key-input" name="doc_key" className="mono" disabled={docDrawerMode === 'edit'} value={docKey} onChange={(e) => setDocKey(e.target.value)} />
        </div>

        {docEditorTab === 'form' ? (
          <>
            {(docCol?.schema.fields ?? []).map((f) => (
              <div className="field" key={f.name}>
                <label htmlFor={`doc-f-${f.name}`}>
                  {f.name} <span className="muted mono" style={{ fontWeight: 400 }}>({f.type})</span>
                </label>
                {f.type === 'boolean' && !f.multi_valued ? (
                  <select id={`doc-f-${f.name}`} name={`field_${f.name}`} value={docFieldValues[f.name] ?? ''} onChange={(e) => setDocFieldValues((p) => ({ ...p, [f.name]: e.target.value }))}>
                    <option value="">(unset)</option>
                    <option value="true">true</option>
                    <option value="false">false</option>
                  </select>
                ) : f.type === 'text' || f.type === 'json' || f.type === 'vector' ? (
                  <textarea
                    id={`doc-f-${f.name}`}
                    name={`field_${f.name}`}
                    className={f.type === 'text' ? undefined : 'code'}
                    rows={f.type === 'text' ? 2 : 3}
                    value={docFieldValues[f.name] ?? ''}
                    onChange={(e) => setDocFieldValues((p) => ({ ...p, [f.name]: e.target.value }))}
                  />
                ) : (
                  <input id={`doc-f-${f.name}`} name={`field_${f.name}`} value={docFieldValues[f.name] ?? ''} onChange={(e) => setDocFieldValues((p) => ({ ...p, [f.name]: e.target.value }))} />
                )}
              </div>
            ))}

            {(docCol?.schema.references ?? []).map((r) => (
              <div className="field" key={r.name}>
                <label htmlFor={`doc-r-${r.name}`}>
                  {r.name} → <span className="muted mono">{r.target_kind ?? 'kind/key'}</span>
                </label>
                <input
                  id={`doc-r-${r.name}`}
                  name={`ref_${r.name}`}
                  className="mono"
                  placeholder={r.target_kind ? 'Comma-separated keys' : 'kind/key, kind/key'}
                  value={docRefValues[r.name] ?? ''}
                  onChange={(e) => setDocRefValues((p) => ({ ...p, [r.name]: e.target.value }))}
                />
              </div>
            ))}
          </>
        ) : (
          <div className="field">
            <label htmlFor="doc-raw-json">JSON</label>
            <textarea id="doc-raw-json" name="doc_raw_json" className="code" rows={14} value={docRawJson} onChange={(e) => setDocRawJson(e.target.value)} />
          </div>
        )}
      </Drawer>

      <ConfirmDialog
        open={deleteTarget !== null}
        title={deleteTarget ? `Delete ${deleteTarget.kind}/${deleteTarget.key}` : 'Delete Document'}
        description={<>Permanently delete <strong className="mono">{deleteTarget?.kind}/{deleteTarget?.key}</strong>?</>}
        confirmLabel="Delete"
        busy={deleting}
        error={deleteErr}
        onConfirm={confirmDeleteDoc}
        onCancel={() => setDeleteTarget(null)}
      />

      <ConfirmDialog
        open={dropOpen}
        title={`Drop "${collection.kind}"`}
        description={<>Permanently delete collection <strong className="mono">{collection.kind}</strong> and all of its shards?</>}
        confirmLabel="Drop Collection"
        requireText={collection.kind}
        busy={dropping}
        error={dropErr}
        onConfirm={confirmDropCollection}
        onCancel={() => setDropOpen(false)}
      />
    </div>
  );
};
