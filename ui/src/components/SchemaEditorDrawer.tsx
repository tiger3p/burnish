import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Plus, Trash2, Link2 } from 'lucide-react';
import { ApiError, apiRequest } from '../api/client';
import {
  BUILTIN_ANALYZERS,
  FIELD_TYPES,
  type CollectionField,
  type CollectionInfo,
  type CollectionReference,
} from '../api/types';
import { Drawer } from './Drawer';

interface SchemaEditorDrawerProps {
  open: boolean;
  mode: 'create' | 'edit';
  collection: CollectionInfo | null;
  prefillKind?: string;
  existingKinds: string[];
  onClose: () => void;
  onSaved: (savedKind: string, message: string) => void;
}

interface DraftField {
  name: string;
  type: string;
  analyzer: string;
  indexed: boolean;
  stored: boolean;
  offsets: boolean;
  fast: boolean;
  multi_valued: boolean;
  dimensions: number;
  metric: string;
  vector_kind?: string;
  /** Preserves untouched advanced schema keys (positions, filter_index, vector_index, sparse_modifier, etc.) across online PATCH. */
  rawExtra?: Record<string, unknown>;
}

interface DraftRef {
  name: string;
  target_mode: 'existing' | 'any' | 'custom';
  target_kind: string;
}

const MANAGED_KEYS = new Set([
  'name',
  'type',
  'analyzer',
  'indexed',
  'stored',
  'offsets',
  'fast',
  'multi_valued',
  'dimensions',
  'metric',
  'vector_kind',
]);

const DEFAULT_CREATE_FIELDS: DraftField[] = [
  { name: 'title', type: 'text', analyzer: 'default', indexed: true, stored: true, offsets: true, fast: false, multi_valued: false, dimensions: 0, metric: 'cosine' },
  { name: 'body', type: 'text', analyzer: 'default', indexed: true, stored: true, offsets: true, fast: false, multi_valued: false, dimensions: 0, metric: 'cosine' },
  { name: 'views', type: 'u64', analyzer: 'default', indexed: true, stored: true, offsets: false, fast: true, multi_valued: false, dimensions: 0, metric: 'cosine' },
];

function isSpatialPointType(type: string): boolean {
  return type === 'point' || type === 'i64_point' || type === 'u64_point';
}

function fieldToDraft(f: CollectionField): DraftField {
  const extra: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(f)) {
    if (!MANAGED_KEYS.has(k) && v !== undefined) extra[k] = v;
  }
  const defaultDims =
    f.type === 'vector' && f.vector_kind !== 'sparse'
      ? 128
      : isSpatialPointType(f.type)
        ? 2
        : 0;
  return {
    name: f.name,
    type: f.type || 'text',
    analyzer: f.analyzer || 'default',
    indexed: f.indexed ?? true,
    stored: f.stored ?? true,
    offsets: f.offsets ?? false,
    fast: f.fast ?? false,
    multi_valued: f.multi_valued ?? false,
    dimensions: typeof f.dimensions === 'number' ? f.dimensions : defaultDims,
    metric: f.metric ?? (f.vector_kind === 'sparse' ? 'dot' : 'cosine'),
    vector_kind: f.vector_kind,
    rawExtra: Object.keys(extra).length > 0 ? extra : undefined,
  };
}

function supportsOffsetsForDraft(f: DraftField): boolean {
  if (!f.indexed) return false;
  if (f.type === 'text' || f.type === 'string') return true;
  if (f.type === 'json') {
    const raw = f.rawExtra as { json_options?: { analyzed_strings?: boolean }; analyzed_strings?: boolean } | undefined;
    return Boolean(raw?.json_options?.analyzed_strings || raw?.analyzed_strings || f.offsets);
  }
  return false;
}

function draftToPayloadField(f: DraftField): Record<string, unknown> {
  const isBinary = f.type === 'binary';
  const isVector = f.type === 'vector';
  const indexed = isBinary ? false : f.indexed;
  const out: Record<string, unknown> = {
    ...(f.rawExtra ?? {}),
    name: f.name.trim(),
    type: f.type,
    indexed,
    stored: f.stored,
  };
  if (f.type === 'text') {
    out.analyzer = f.analyzer || 'default';
    out.offsets = indexed ? f.offsets : false;
    out.fast = f.fast;
  } else if (isVector) {
    if (f.vector_kind) out.vector_kind = f.vector_kind;
    if (f.vector_kind === 'sparse') {
      out.dimensions = f.dimensions ?? 0;
      out.metric = f.metric || 'dot';
    } else {
      out.dimensions = Math.max(1, Math.round(f.dimensions || 128));
      out.metric = f.metric || 'cosine';
    }
    delete out.fast;
    delete out.offsets;
  } else {
    out.fast = f.fast;
    if (supportsOffsetsForDraft({ ...f, indexed })) {
      out.offsets = f.offsets;
    } else {
      delete out.offsets;
    }
    if (isSpatialPointType(f.type)) {
      out.dimensions = Math.min(16, Math.max(1, Math.round(f.dimensions || 2)));
    } else {
      delete out.dimensions;
    }
  }
  if (f.multi_valued && !isVector) {
    out.multi_valued = true;
  } else {
    delete out.multi_valued;
  }
  return out;
}

function draftToPayloadRef(r: DraftRef): CollectionReference {
  return {
    name: r.name.trim(),
    target_kind: r.target_mode === 'any' ? null : r.target_kind.trim() || null,
  };
}

export const SchemaEditorDrawer: React.FC<SchemaEditorDrawerProps> = ({
  open,
  mode,
  collection,
  prefillKind,
  existingKinds,
  onClose,
  onSaved,
}) => {
  const [editorTab, setEditorTab] = useState<'visual' | 'json'>('visual');
  const [kindName, setKindName] = useState('article');
  const [shards, setShards] = useState(2);
  const [replicas, setReplicas] = useState(1);
  const [defaultTtlMs, setDefaultTtlMs] = useState(0);
  const [fields, setFields] = useState<DraftField[]>(DEFAULT_CREATE_FIELDS);
  const [refs, setRefs] = useState<DraftRef[]>([]);
  const [preservedAnalyzers, setPreservedAnalyzers] = useState<Array<{ name: string; [k: string]: unknown }> | undefined>(undefined);
  const [rawJson, setRawJson] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const existingKindsRef = useRef(existingKinds);
  existingKindsRef.current = existingKinds;

  const customAnalyzerNames = useMemo(
    () => (preservedAnalyzers ?? []).map((a) => a.name).filter((n) => n && !BUILTIN_ANALYZERS.some((b) => b.value === n)),
    [preservedAnalyzers],
  );

  const buildPayloadObject = (): Record<string, unknown> => {
    const validFields = fields.filter((f) => f.name.trim().length > 0).map(draftToPayloadField);
    const validRefs = refs.filter((r) => r.name.trim().length > 0).map(draftToPayloadRef);
    const payload: Record<string, unknown> = {
      fields: validFields,
      references: validRefs,
      default_ttl_ms: Math.max(0, Math.round(defaultTtlMs || 0)),
    };
    if (preservedAnalyzers && preservedAnalyzers.length > 0) {
      payload.analyzers = preservedAnalyzers;
    }
    if (mode === 'create') {
      payload.shards = Math.max(1, Math.round(shards || 1));
      payload.replicas = Math.max(1, Math.round(replicas || 1));
    }
    return payload;
  };

  // Only initialize form state when the drawer opens or target collection changes (never on unrelated re-renders!)
  const collectionKey = collection ? `${collection.kind}@${collection.revision}` : '';
  useEffect(() => {
    if (!open) return;
    const kinds = existingKindsRef.current;
    setError(null);
    setEditorTab('visual');
    if (mode === 'edit' && collection) {
      setKindName(collection.kind);
      setDefaultTtlMs(collection.default_ttl_ms ?? collection.schema.default_ttl_ms ?? 0);
      setFields((collection.schema.fields ?? []).map(fieldToDraft));
      setRefs(
        (collection.schema.references ?? []).map((r) => ({
          name: r.name,
          target_mode: !r.target_kind ? 'any' : kinds.includes(r.target_kind) ? 'existing' : 'custom',
          target_kind: r.target_kind ?? '',
        })),
      );
      setPreservedAnalyzers(collection.schema.analyzers);
      setRawJson(
        JSON.stringify(
          {
            fields: collection.schema.fields ?? [],
            references: collection.schema.references ?? [],
            ...(collection.schema.analyzers?.length ? { analyzers: collection.schema.analyzers } : {}),
            default_ttl_ms: collection.default_ttl_ms ?? 0,
          },
          null,
          2,
        ),
      );
    } else {
      setKindName(prefillKind || (kinds.includes('article') ? '' : 'article'));
      setShards(2);
      setReplicas(1);
      setDefaultTtlMs(0);
      setFields(DEFAULT_CREATE_FIELDS.map((f) => ({ ...f })));
      setRefs([]);
      setPreservedAnalyzers(undefined);
    }
  }, [open, mode, collectionKey, prefillKind]); // eslint-disable-line react-hooks/exhaustive-deps

  const switchEditorTab = (next: 'visual' | 'json') => {
    setError(null);
    if (next === 'json') {
      setRawJson(JSON.stringify(buildPayloadObject(), null, 2));
      setEditorTab('json');
      return;
    }
    try {
      const parsed = JSON.parse(rawJson) as Record<string, unknown>;
      if (mode === 'create') {
        if (typeof parsed.shards === 'number') setShards(parsed.shards);
        if (typeof parsed.replicas === 'number') setReplicas(parsed.replicas);
      }
      if (typeof parsed.default_ttl_ms === 'number') setDefaultTtlMs(parsed.default_ttl_ms);
      if (Array.isArray(parsed.fields)) {
        setFields((parsed.fields as CollectionField[]).map(fieldToDraft));
      }
      if (Array.isArray(parsed.references)) {
        setRefs(
          (parsed.references as CollectionReference[]).map((r) => ({
            name: r.name ?? '',
            target_mode: !r.target_kind ? 'any' : existingKinds.includes(r.target_kind) ? 'existing' : 'custom',
            target_kind: r.target_kind ?? '',
          })),
        );
      }
      setPreservedAnalyzers(
        Array.isArray(parsed.analyzers)
          ? (parsed.analyzers as Array<{ name: string; [k: string]: unknown }>)
          : undefined,
      );
      setEditorTab('visual');
    } catch (err) {
      setError(`Cannot switch to Visual Builder — invalid JSON: ${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleSubmit = async () => {
    const k = kindName.trim();
    if (!k) {
      setError('Collection kind name is required.');
      return;
    }
    setError(null);
    setSaving(true);
    try {
      let body: unknown;
      if (editorTab === 'json') {
        JSON.parse(rawJson);
        body = rawJson;
      } else {
        const payload = buildPayloadObject();
        if ((payload.fields as unknown[]).length === 0) {
          setError('Define at least one field.');
          setSaving(false);
          return;
        }
        body = payload;
      }

      if (mode === 'create') {
        await apiRequest('PUT', `/v1/collections/${encodeURIComponent(k)}`, body);
        onSaved(k, `Collection "${k}" created.`);
      } else {
        await apiRequest('PATCH', `/v1/collections/${encodeURIComponent(k)}`, body);
        onSaved(k, `Schema updated online for "${k}".`);
      }
      onClose();
    } catch (err) {
      if (err instanceof ApiError) {
        setError(`${err.code}${err.path ? ` at ${err.path}` : ''}${err.detail ? ` — ${err.detail}` : ''}`);
      } else {
        setError(err instanceof Error ? err.message : 'Save failed');
      }
    } finally {
      setSaving(false);
    }
  };

  const schemaDiff = useMemo(() => {
    if (mode !== 'edit' || !collection) return null;
    const origFields = new Map((collection.schema.fields ?? []).map((f) => [f.name, f]));
    const origRefs = new Map((collection.schema.references ?? []).map((r) => [r.name, r]));

    let nextFieldsList: Array<{ name: string; type?: string; analyzer?: string; indexed?: boolean; stored?: boolean; offsets?: boolean; fast?: boolean; multi_valued?: boolean; dimensions?: number; metric?: string }> = [];
    let nextRefsList: Array<{ name: string; target_kind?: string | null }> = [];

    if (editorTab === 'json') {
      try {
        const parsed = JSON.parse(rawJson) as { fields?: typeof nextFieldsList; references?: typeof nextRefsList };
        nextFieldsList = Array.isArray(parsed.fields) ? parsed.fields.filter((f) => f && f.name) : [];
        nextRefsList = Array.isArray(parsed.references) ? parsed.references.filter((r) => r && r.name) : [];
      } catch {
        return null;
      }
    } else {
      nextFieldsList = fields
        .filter((f) => f.name.trim())
        .map((f) => draftToPayloadField(f) as (typeof nextFieldsList)[number]);
      nextRefsList = refs
        .filter((r) => r.name.trim())
        .map((r) => ({
          name: r.name.trim(),
          target_kind: r.target_mode === 'any' ? null : r.target_kind.trim() || null,
        }));
    }

    const nextFieldsMap = new Map(nextFieldsList.map((f) => [f.name, f]));
    const nextRefsMap = new Map(nextRefsList.map((r) => [r.name, r]));

    const added: string[] = [];
    const modified: string[] = [];
    const removed: string[] = [];

    for (const [name, nf] of nextFieldsMap) {
      const of = origFields.get(name);
      if (!of) {
        added.push(`${name} (${nf.type ?? 'field'})`);
      } else {
        const changed =
          of.type !== nf.type ||
          (of.indexed !== false) !== (nf.indexed !== false) ||
          (of.stored !== false) !== (nf.stored !== false) ||
          Boolean(of.offsets) !== Boolean(nf.offsets) ||
          Boolean(of.fast) !== Boolean(nf.fast) ||
          Boolean(of.multi_valued) !== Boolean(nf.multi_valued) ||
          (of.type === 'text' && (of.analyzer || 'default') !== (nf.analyzer || 'default')) ||
          (of.type === 'vector' && (of.dimensions !== nf.dimensions || (of.metric || 'cosine') !== (nf.metric || 'cosine')));
        if (changed) modified.push(`${name} (${nf.type ?? of.type})`);
      }
    }
    for (const [name, of] of origFields) {
      if (!nextFieldsMap.has(name)) removed.push(`${name} (${of.type})`);
    }
    for (const [name, nr] of nextRefsMap) {
      const or = origRefs.get(name);
      if (!or) added.push(`ref:${name} → ${nr.target_kind ?? '*'}`);
      else if ((or.target_kind ?? null) !== (nr.target_kind ?? null)) modified.push(`ref:${name} → ${nr.target_kind ?? '*'}`);
    }
    for (const [name] of origRefs) {
      if (!nextRefsMap.has(name)) removed.push(`ref:${name}`);
    }
    return { added, modified, removed, total: added.length + modified.length + removed.length };
  }, [mode, collection, editorTab, rawJson, fields, refs]);

  const updateField = (idx: number, patch: Partial<DraftField>) => {
    setFields((prev) => prev.map((f, i) => (i === idx ? { ...f, ...patch } : f)));
  };

  const addField = () => {
    setFields((prev) => [
      ...prev,
      { name: '', type: 'text', analyzer: 'default', indexed: true, stored: true, offsets: true, fast: false, multi_valued: false, dimensions: 0, metric: 'cosine' },
    ]);
  };

  const addRef = () => {
    const defaultTarget = existingKinds.find((x) => x !== kindName) ?? existingKinds[0] ?? '';
    setRefs((prev) => [
      ...prev,
      { name: '', target_mode: defaultTarget ? 'existing' : 'custom', target_kind: defaultTarget },
    ]);
  };

  return (
    <Drawer
      open={open}
      width={640}
      title={mode === 'create' ? 'Create Collection' : `Edit Schema — ${kindName}`}
      subtitle={
        mode === 'create'
          ? 'Partitions [0, u64_max] automatically and balances Multi-Raft voters across live nodes.'
          : 'Applies zero-downtime online schema evolution via PATCH /v1/collections.'
      }
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose}>Cancel</button>
          <button type="button" className="btn btn-primary" disabled={saving} onClick={() => void handleSubmit()}>
            {saving ? 'Saving...' : mode === 'create' ? 'Create Collection' : 'Apply Online PATCH'}
          </button>
        </>
      }
    >
      <div className="row" style={{ justifyContent: 'space-between', marginBottom: 14 }}>
        <div className="segmented">
          <button type="button" className={editorTab === 'visual' ? 'active' : ''} onClick={() => switchEditorTab('visual')}>
            Visual Builder
          </button>
          <button type="button" className={editorTab === 'json' ? 'active' : ''} onClick={() => switchEditorTab('json')}>
            Raw JSON
          </button>
        </div>
        {mode === 'edit' && <span className="badge badge-blue">Online Zero-Downtime PATCH</span>}
      </div>

      {error && <div className="alert alert-error">{error}</div>}

      {editorTab === 'visual' ? (
        <>
          <div style={{ display: 'grid', gridTemplateColumns: mode === 'create' ? '2fr 1fr 1fr 1fr' : '2fr 1fr', gap: 10, marginBottom: 14 }}>
            <div className="field" style={{ marginBottom: 0 }}>
              <label htmlFor="se-kind">Collection Kind</label>
              <input
                id="se-kind"
                name="kind"
                value={kindName}
                disabled={mode === 'edit'}
                placeholder="e.g. article"
                onChange={(e) => setKindName(e.target.value)}
              />
            </div>
            {mode === 'create' && (
              <>
                <div className="field" style={{ marginBottom: 0 }}>
                  <label htmlFor="se-shards">Shards</label>
                  <input id="se-shards" name="shards" type="number" min={1} max={128} value={shards} onChange={(e) => setShards(Number(e.target.value))} />
                </div>
                <div className="field" style={{ marginBottom: 0 }}>
                  <label htmlFor="se-replicas">Replicas</label>
                  <input id="se-replicas" name="replicas" type="number" min={1} max={7} value={replicas} onChange={(e) => setReplicas(Number(e.target.value))} />
                </div>
              </>
            )}
            <div className="field" style={{ marginBottom: 0 }}>
              <label htmlFor="se-ttl">Default TTL (ms)</label>
              <input id="se-ttl" name="ttl" type="number" min={0} value={defaultTtlMs} onChange={(e) => setDefaultTtlMs(Number(e.target.value))} />
            </div>
          </div>

          <div className="row" style={{ justifyContent: 'space-between', marginBottom: 8 }}>
            <strong style={{ fontSize: 12.5 }}>Fields ({fields.length})</strong>
            <button type="button" className="btn btn-sm" onClick={addField}>
              <Plus size={12} /> Add Field
            </button>
          </div>

          {fields.map((f, idx) => {
            const typeOptions = FIELD_TYPES.includes(f.type as (typeof FIELD_TYPES)[number])
              ? [...FIELD_TYPES]
              : [...FIELD_TYPES, f.type];
            const isSparseVec = f.type === 'vector' && f.vector_kind === 'sparse';

            return (
              <div key={idx} className="builder-row">
                <div style={{ display: 'grid', gridTemplateColumns: '1.4fr 1fr 1.4fr auto', gap: 8, alignItems: 'center' }}>
                  <input
                    id={`se-fn-${idx}`}
                    name={`field_name_${idx}`}
                    aria-label="Field name"
                    placeholder="field_name"
                    className="mono"
                    value={f.name}
                    onChange={(e) => updateField(idx, { name: e.target.value })}
                  />
                  <select
                    id={`se-ft-${idx}`}
                    name={`field_type_${idx}`}
                    aria-label="Field type"
                    value={f.type}
                    onChange={(e) => {
                      const nextType = e.target.value;
                      const nextDims =
                        nextType === 'vector'
                          ? (f.type === 'vector' && f.dimensions > 0 ? f.dimensions : 128)
                          : isSpatialPointType(nextType)
                            ? (isSpatialPointType(f.type) && f.dimensions >= 1 && f.dimensions <= 16 ? f.dimensions : 2)
                            : 0;
                      const nextIndexed = nextType === 'binary' ? false : f.type === 'binary' ? true : f.indexed;
                      updateField(idx, {
                        type: nextType,
                        indexed: nextIndexed,
                        offsets: nextType === 'text' && nextIndexed,
                        fast: nextType !== 'text' && nextType !== 'vector',
                        multi_valued: nextType === 'vector' ? false : f.multi_valued,
                        dimensions: nextDims,
                        metric: nextType === 'vector' ? (f.metric || 'cosine') : f.metric,
                        vector_kind: undefined,
                        rawExtra: undefined,
                      });
                    }}
                  >
                    {typeOptions.map((ft) => (
                      <option key={ft} value={ft}>{ft}</option>
                    ))}
                  </select>

                  {f.type === 'text' ? (
                    <select
                      id={`se-fa-${idx}`}
                      name={`field_analyzer_${idx}`}
                      aria-label="Field analyzer"
                      value={f.analyzer}
                      onChange={(e) => updateField(idx, { analyzer: e.target.value })}
                    >
                      {BUILTIN_ANALYZERS.map((a) => (
                        <option key={a.value} value={a.value}>{a.label}</option>
                      ))}
                      {customAnalyzerNames.map((ca) => (
                        <option key={ca} value={ca}>{ca} (custom)</option>
                      ))}
                      {!BUILTIN_ANALYZERS.some((b) => b.value === f.analyzer) && !customAnalyzerNames.includes(f.analyzer) && (
                        <option value={f.analyzer}>{f.analyzer}</option>
                      )}
                    </select>
                  ) : f.type === 'vector' ? (
                    isSparseVec ? (
                      <span className="muted mono" style={{ fontSize: 11.5 }}>sparse vector</span>
                    ) : (
                      <div className="row" style={{ gap: 6, flexWrap: 'nowrap' }}>
                        <input
                          id={`se-fdim-${idx}`}
                          name={`field_dims_${idx}`}
                          type="number"
                          min={1}
                          max={4096}
                          aria-label="Vector dimensions"
                          style={{ width: 72 }}
                          value={f.dimensions}
                          onChange={(e) => updateField(idx, { dimensions: Number(e.target.value) })}
                        />
                        <select
                          id={`se-fmet-${idx}`}
                          name={`field_metric_${idx}`}
                          aria-label="Vector metric"
                          value={f.metric}
                          onChange={(e) => updateField(idx, { metric: e.target.value })}
                        >
                          <option value="cosine">cosine</option>
                          <option value="dot">dot</option>
                          <option value="l2">l2</option>
                          <option value="manhattan">manhattan</option>
                        </select>
                      </div>
                    )
                  ) : isSpatialPointType(f.type) ? (
                    <div className="row" style={{ gap: 6, flexWrap: 'nowrap' }}>
                      <input
                        id={`se-fdim-${idx}`}
                        name={`field_dims_${idx}`}
                        type="number"
                        min={1}
                        max={16}
                        aria-label="Point dimensions"
                        style={{ width: 72 }}
                        value={f.dimensions || 2}
                        onChange={(e) => updateField(idx, { dimensions: Math.min(16, Math.max(1, Number(e.target.value) || 2)) })}
                      />
                      <span className="muted" style={{ fontSize: 11.5 }}>dims (1–16)</span>
                    </div>
                  ) : (
                    <span className="muted" style={{ fontSize: 11.5 }}>scalar / exact</span>
                  )}

                  <button
                    type="button"
                    className="btn btn-ghost btn-icon"
                    aria-label="Remove field"
                    onClick={() => setFields((prev) => prev.filter((_, i) => i !== idx))}
                  >
                    <Trash2 size={14} />
                  </button>
                </div>

                <div className="row" style={{ gap: 6 }}>
                  {f.type !== 'binary' && (
                    <button
                      type="button"
                      className={`flag-toggle ${f.indexed ? 'on' : ''}`}
                      onClick={() => {
                        const nextIndexed = !f.indexed;
                        updateField(idx, {
                          indexed: nextIndexed,
                          offsets: nextIndexed ? f.offsets : false,
                        });
                      }}
                    >
                      indexed
                    </button>
                  )}
                  <button type="button" className={`flag-toggle ${f.stored ? 'on' : ''}`} onClick={() => updateField(idx, { stored: !f.stored })}>
                    stored
                  </button>
                  {supportsOffsetsForDraft(f) && (
                    <button type="button" className={`flag-toggle ${f.offsets ? 'on' : ''}`} onClick={() => updateField(idx, { offsets: !f.offsets })} title="Required for search highlighting">
                      offsets (highlight)
                    </button>
                  )}
                  {f.type !== 'vector' && (
                    <button type="button" className={`flag-toggle ${f.fast ? 'on' : ''}`} onClick={() => updateField(idx, { fast: !f.fast })} title="Columnar fast field for range, sort, and aggregations">
                      fast
                    </button>
                  )}
                  {f.type !== 'vector' && (
                    <button type="button" className={`flag-toggle ${f.multi_valued ? 'on' : ''}`} onClick={() => updateField(idx, { multi_valued: !f.multi_valued })}>
                      multi
                    </button>
                  )}
                </div>
              </div>
            );
          })}

          <div className="row" style={{ justifyContent: 'space-between', marginTop: 18, marginBottom: 8 }}>
            <div className="row" style={{ gap: 6 }}>
              <Link2 size={13} className="muted" />
              <strong style={{ fontSize: 12.5 }}>References / Join Edges ({refs.length})</strong>
            </div>
            <button type="button" className="btn btn-sm" onClick={addRef}>
              <Plus size={12} /> Add Reference
            </button>
          </div>

          {refs.length === 0 ? (
            <div className="field-hint" style={{ padding: '8px 10px', border: '1px dashed var(--border-strong)', borderRadius: 5 }}>
              Add outgoing references (e.g. <code>by_author → author</code>) to connect this collection in the ERD and query across collections with zero re-indexing.
            </div>
          ) : (
            refs.map((r, idx) => (
              <div key={idx} className="builder-row">
                <div style={{ display: 'grid', gridTemplateColumns: '1.2fr 1fr 1.2fr auto', gap: 8, alignItems: 'center' }}>
                  <input
                    id={`se-rn-${idx}`}
                    name={`ref_name_${idx}`}
                    aria-label="Reference name"
                    className="mono"
                    placeholder="by_author"
                    value={r.name}
                    onChange={(e) => setRefs((prev) => prev.map((x, i) => (i === idx ? { ...x, name: e.target.value } : x)))}
                  />
                  <select
                    id={`se-rm-${idx}`}
                    name={`ref_mode_${idx}`}
                    aria-label="Target mode"
                    value={r.target_mode}
                    onChange={(e) => {
                      const tm = e.target.value as DraftRef['target_mode'];
                      setRefs((prev) =>
                        prev.map((x, i) =>
                          i === idx
                            ? {
                                ...x,
                                target_mode: tm,
                                target_kind: tm === 'any' ? '' : tm === 'existing' ? existingKinds[0] ?? '' : x.target_kind,
                              }
                            : x,
                        ),
                      );
                    }}
                  >
                    {existingKinds.length > 0 && <option value="existing">Existing Kind</option>}
                    <option value="custom">Custom Kind Name</option>
                    <option value="any">* Any (Polymorphic)</option>
                  </select>

                  {r.target_mode === 'existing' && existingKinds.length > 0 ? (
                    <select
                      id={`se-rt-${idx}`}
                      name={`ref_target_${idx}`}
                      aria-label="Target collection"
                      value={r.target_kind}
                      onChange={(e) => setRefs((prev) => prev.map((x, i) => (i === idx ? { ...x, target_kind: e.target.value } : x)))}
                    >
                      {existingKinds.map((k) => (
                        <option key={k} value={k}>{k}</option>
                      ))}
                    </select>
                  ) : r.target_mode === 'custom' ? (
                    <input
                      id={`se-rt-${idx}`}
                      name={`ref_target_${idx}`}
                      aria-label="Custom target collection"
                      className="mono"
                      placeholder="author"
                      value={r.target_kind}
                      onChange={(e) => setRefs((prev) => prev.map((x, i) => (i === idx ? { ...x, target_kind: e.target.value } : x)))}
                    />
                  ) : (
                    <span className="muted mono" style={{ fontSize: 11.5 }}>null (any target kind)</span>
                  )}

                  <button
                    type="button"
                    className="btn btn-ghost btn-icon"
                    aria-label="Remove reference"
                    onClick={() => setRefs((prev) => prev.filter((_, i) => i !== idx))}
                  >
                    <Trash2 size={14} />
                  </button>
                </div>
              </div>
            ))
          )}
        </>
      ) : (
        <div className="field">
          <label htmlFor="se-raw-json">
            {mode === 'create' ? `PUT /v1/collections/${kindName || '{kind}'}` : `PATCH /v1/collections/${kindName}`}
          </label>
          <textarea
            id="se-raw-json"
            name="raw_json"
            className="code"
            rows={20}
            value={rawJson}
            onChange={(e) => setRawJson(e.target.value)}
          />
        </div>
      )}

      {schemaDiff && schemaDiff.total > 0 && (
        <div className="schema-diff-box" style={{ marginTop: 14 }}>
          <div className="kpi-label" style={{ marginBottom: 6 }}>
            Pending Changes ({schemaDiff.total})
          </div>
          <div style={{ display: 'grid', gap: 4, fontSize: 12 }}>
            {schemaDiff.added.map((s) => (
              <div key={`+${s}`} className="mono diff-add">+ {s}</div>
            ))}
            {schemaDiff.modified.map((s) => (
              <div key={`~${s}`} className="mono diff-mod">~ {s}</div>
            ))}
            {schemaDiff.removed.map((s) => (
              <div key={`-${s}`} className="mono diff-rem">- {s}</div>
            ))}
          </div>
        </div>
      )}
    </Drawer>
  );
};
