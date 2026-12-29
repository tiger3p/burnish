import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Play,
  Copy,
  Check,
  History,
  Star,
  Trash2,
  ChevronDown,
  ChevronRight,
  Link2,
  Plus,
  X,
} from 'lucide-react';
import { ApiError, apiRequest, apiRequestTextWithStatus, apiRequestWithStatus, stringifyJsonLossless } from '../../api/client';
import type { CollectionInfo, ExplainNode, SearchResult } from '../../api/types';
import { DropdownMenu, type MenuAction } from '../DropdownMenu';
import { useToast } from '../ToastContext';
import type { DocTarget } from './DocPreviewDrawer';
import { JsonCodeEditor, type EditorSchemaHints } from './JsonCodeEditor';
import { JsonTreeView } from './JsonTreeView';

import {
  type ConsoleTab,
  HISTORY_KEY,
  MAX_TABS,
  type QueryHistoryEntry,
  REST_PRESETS,
  SAVED_KEY,
  buildCurlCommand,
  decodeSnippetEntities,
  formatSourceCompact,
  hitKeyString,
  loadJsonList,
  loadSavedTabs,
  makeTab,
  saveJsonList,
  saveTabs,
} from './queryConsoleHelpers';
export interface ExternalDslPayload {
  id: number;
  kind?: string;
  dsl: string;
  autoRun?: boolean;
}

interface QueryConsoleProps {
  collections: CollectionInfo[];
  initialKind?: string | null;
  externalDsl?: ExternalDslPayload | null;
  onConsumeExternalDsl?: () => void;
  onOpenRefDoc: (target: DocTarget) => void;
}

const HighlightText: React.FC<{ html: string }> = ({ html }) => {
  const parts = html.split(/(<(?:mark|em)>[\s\S]*?<\/(?:mark|em)>)/gi);
  return (
    <>
      {parts.map((part, i) => {
        const m = part.match(/^<(?:mark|em)>([\s\S]*)<\/(?:mark|em)>$/i);
        if (m) return <mark key={i} className="hl-mark">{decodeSnippetEntities(m[1])}</mark>;
        return <React.Fragment key={i}>{decodeSnippetEntities(part)}</React.Fragment>;
      })}
    </>
  );
};

const ExplainTree: React.FC<{ node: ExplainNode }> = ({ node }) => (
  <div className="explain-node">
    <div>
      <strong className="mono tabular">{Number(node.value).toFixed(4)}</strong>{' '}
      <span className="muted">{node.description}</span>
    </div>
    {node.details && node.details.length > 0 && (
      <div>
        {node.details.map((child, i) => (
          <ExplainTree key={i} node={child} />
        ))}
      </div>
    )}
  </div>
);

export const QueryConsole: React.FC<QueryConsoleProps> = ({
  collections,
  initialKind,
  externalDsl,
  onConsumeExternalDsl,
  onOpenRefDoc,
}) => {
  const toast = useToast();
  const defaultKind = initialKind || collections[0]?.kind || 'article';

  const [tabs, setTabs] = useState<ConsoleTab[]>(() => loadSavedTabs(defaultKind));
  const [activeTabId, setActiveTabId] = useState<string>(() => tabs[0]?.id ?? '');
  const [renamingTabId, setRenamingTabId] = useState<string | null>(null);
  const [renameDraft, setRenameDraft] = useState('');

  const [dslView, setDslView] = useState<'hits' | 'tree' | 'raw'>('hits');
  const [restView, setRestView] = useState<'tree' | 'raw'>('tree');
  const [historyOpen, setHistoryOpen] = useState(false);

  const activeTab = useMemo(
    () => tabs.find((t) => t.id === activeTabId) ?? tabs[0],
    [tabs, activeTabId],
  );

  const updateActiveTab = useCallback(
    (patch: Partial<ConsoleTab>) => {
      setTabs((prev) => {
        const next = prev.map((t) => (t.id === activeTab.id ? { ...t, ...patch } : t));
        saveTabs(next);
        return next;
      });
    },
    [activeTab.id],
  );

  const collection = useMemo(
    () => collections.find((c) => c.kind === activeTab.kind) ?? collections[0] ?? null,
    [collections, activeTab.kind],
  );
  const kind = collection?.kind || activeTab.kind || 'article';

  useEffect(() => {
    if (!initialKind) return;
    setTabs((prev) => {
      const target = prev.find((t) => t.id === activeTabId) ?? prev[0];
      if (!target || target.kind === initialKind) return prev;
      const next = prev.map((t) => (t.id === target.id ? { ...t, kind: initialKind } : t));
      saveTabs(next);
      return next;
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialKind]);

  useEffect(() => {
    if (collections.length === 0) return;
    setTabs((prev) => {
      let changed = false;
      const next = prev.map((t) => {
        if (!collections.some((c) => c.kind === t.kind)) {
          changed = true;
          return { ...t, kind: collections[0].kind };
        }
        return t;
      });
      if (changed) saveTabs(next);
      return changed ? next : prev;
    });
  }, [collections]);

  // DSL execution state
  const [searchResult, setSearchResult] = useState<SearchResult | null>(null);
  const [searchTookMs, setSearchTookMs] = useState<number | null>(null);
  const [searchError, setSearchError] = useState<string | null>(null);
  const [searching, setSearching] = useState(false);
  const [expandedExplain, setExpandedExplain] = useState<Record<string, boolean>>({});
  const [copiedCurl, setCopiedCurl] = useState(false);
  const [copiedRaw, setCopiedRaw] = useState(false);

  const [history, setHistory] = useState<QueryHistoryEntry[]>(() => loadJsonList(HISTORY_KEY));
  const [saved, setSaved] = useState<QueryHistoryEntry[]>(() => loadJsonList(SAVED_KEY));
  const [saveName, setSaveName] = useState('');
  const lastConsumedRef = useRef<number | null>(null);

  // REST execution state
  const [restStatus, setRestStatus] = useState<number | null>(null);
  const [restTookMs, setRestTookMs] = useState<number | null>(null);
  const [restResponse, setRestResponse] = useState<string>('');
  const [restParsedJson, setRestParsedJson] = useState<unknown>(undefined);
  const [restError, setRestError] = useState<string | null>(null);
  const [restRunning, setRestRunning] = useState(false);

  const highlightFields = useMemo(
    () => (collection?.schema.fields ?? []).filter((f) => f.type === 'text' && f.offsets && f.stored !== false).map((f) => f.name),
    [collection],
  );
  const denseVectorField = useMemo(
    () => (collection?.schema.fields ?? []).find((f) => f.type === 'vector' && f.vector_kind !== 'sparse'),
    [collection],
  );

  const schemaHints = useMemo<EditorSchemaHints | undefined>(() => {
    if (!collection) return undefined;
    return {
      kind: collection.kind,
      fields: (collection.schema.fields ?? []).map((f) => ({ name: f.name, type: f.type })),
      references: (collection.schema.references ?? []).map((r) => ({ name: r.name, target_kind: r.target_kind })),
    };
  }, [collection]);

  const runDsl = useCallback(
    async (overrideDsl?: string, overrideKind?: string) => {
      const bodyStr = overrideDsl ?? activeTab.dslText;
      const runKind = overrideKind ?? kind;
      setSearching(true);
      setSearchError(null);
      const t0 = performance.now();
      try {
        JSON.parse(bodyStr);
        const res = await apiRequest<SearchResult>('POST', '/v1/search', bodyStr, { lossless: true });
        const elapsed = performance.now() - t0;
        setSearchResult(res);
        setSearchTookMs(elapsed);

        const nextExplain: Record<string, boolean> = {};
        for (const h of res.hits) {
          if (h.explanation) nextExplain[hitKeyString(h)] = true;
        }
        setExpandedExplain(nextExplain);

        setHistory((prev) => {
          const entry: QueryHistoryEntry = {
            id: `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
            ts: Date.now(),
            kind: runKind,
            dsl: bodyStr,
            hits: Number(res.count),
            tookMs: elapsed,
          };
          const next = [entry, ...prev.filter((p) => p.dsl.trim() !== bodyStr.trim())].slice(0, 15);
          saveJsonList(HISTORY_KEY, next);
          return next;
        });
      } catch (err) {
        setSearchResult(null);
        setSearchError(err instanceof ApiError ? `${err.code}${err.detail ? `: ${err.detail}` : ''}` : err instanceof Error ? err.message : 'Search failed');
      } finally {
        setSearching(false);
      }
    },
    [activeTab.dslText, kind],
  );

  useEffect(() => {
    if (externalDsl && externalDsl.id !== lastConsumedRef.current) {
      lastConsumedRef.current = externalDsl.id;
      const targetKind = externalDsl.kind || kind;
      const isJoin = externalDsl.dsl.includes('"relation"') || externalDsl.dsl.includes('"include"');
      const title = isJoin ? `Join: ${targetKind}` : targetKind;
      const nextTab = makeTab(1, targetKind, {
        title,
        mode: 'dsl',
        kind: targetKind,
        dslText: externalDsl.dsl,
      });
      setTabs((prev) => {
        const next = prev.length >= MAX_TABS ? [...prev.slice(1), nextTab] : [...prev, nextTab];
        saveTabs(next);
        return next;
      });
      setActiveTabId(nextTab.id);
      if (externalDsl.autoRun) void runDsl(externalDsl.dsl, targetKind);
      onConsumeExternalDsl?.();
    }
  }, [externalDsl, kind, runDsl, onConsumeExternalDsl]);

  const applyPreset = useCallback(
    (preset: 'match_all' | 'term_explain' | 'highlight' | 'join' | 'vector') => {
      const firstText = (collection?.schema.fields ?? []).find((f) => f.type === 'text')?.name ?? 'title';
      const firstRef = (collection?.schema.references ?? []).find((r) => r.target_kind);

      let obj: Record<string, unknown>;
      if (preset === 'match_all') {
        obj = { kinds: [kind], query: 'match_all', source: true, limit: 20 };
      } else if (preset === 'term_explain') {
        obj = { kinds: [kind], query: { match: { field: firstText, text: 'burnish' } }, source: true, explain: true, limit: 10 };
      } else if (preset === 'highlight') {
        obj = {
          kinds: [kind],
          query: { match: { field: firstText, text: 'burnish' } },
          source: true,
          highlight: { fields: highlightFields.length > 0 ? highlightFields.slice(0, 2) : [firstText], max_passages: 2, passage_chars: 140 },
          explain: true,
          limit: 10,
        };
      } else if (preset === 'vector' && denseVectorField) {
        const dims = Math.max(1, denseVectorField.dimensions ?? 4);
        obj = {
          kinds: [kind],
          retrieve: {
            vector: { field: denseVectorField.name, nearest: { dense: Array.from({ length: dims }, (_, i) => (i === 0 ? 1.0 : 0.2)) } },
          },
          source: true,
          limit: 10,
        };
      } else {
        const refField = firstRef?.name ?? 'by_author';
        const refTarget = firstRef?.target_kind ?? 'author';
        obj = {
          kinds: [kind],
          filter: {
            relation: {
              as: refField,
              field: refField,
              direction: 'outgoing',
              targets: [refTarget],
            },
          },
          include: {
            [refField]: {
              field: refField,
              direction: 'outgoing',
              targets: [refTarget],
              limit: 5,
              source: true,
            },
          },
          source: true,
          limit: 20,
        };
      }
      updateActiveTab({ dslText: JSON.stringify(obj, null, 2) });
    },
    [collection, denseVectorField, highlightFields, kind, updateActiveTab],
  );

  const templateMenuItems = useMemo<MenuAction[]>(() => {
    const items: MenuAction[] = [
      { id: 't-all', label: 'Match All', onSelect: () => applyPreset('match_all') },
      { id: 't-term', label: 'Term + BM25 Explain', onSelect: () => applyPreset('term_explain') },
      { id: 't-hl', label: 'Highlight + Explain', disabled: highlightFields.length === 0, onSelect: () => applyPreset('highlight') },
      { id: 't-join', label: 'Multi-Hop Join', onSelect: () => applyPreset('join') },
    ];
    if (denseVectorField) {
      items.push({ id: 't-vec', label: 'Vector Nearest', onSelect: () => applyPreset('vector') });
    }
    return items;
  }, [applyPreset, denseVectorField, highlightFields.length]);

  const restPresetMenuItems = useMemo<MenuAction[]>(
    () =>
      REST_PRESETS.map((p) => ({
        id: p.label,
        label: p.label,
        onSelect: () => {
          updateActiveTab({
            restMethod: p.method,
            restPath: p.path,
            ...(p.body ? { restBody: p.body } : {}),
          });
        },
      })),
    [updateActiveTab],
  );

  const runRest = async () => {
    const trimmedPath = activeTab.restPath.trim();
    if (!trimmedPath || !trimmedPath.startsWith('/') || trimmedPath.startsWith('//')) {
      setRestError('Path must start with a single "/" (e.g. /v1/collections).');
      return;
    }
    setRestRunning(true);
    setRestError(null);
    setRestStatus(null);
    setRestParsedJson(undefined);
    const t0 = performance.now();
    try {
      const isMetricsText = trimmedPath === '/metrics' || trimmedPath === '/v1/cluster/metrics';
      if (activeTab.restMethod === 'GET' && isMetricsText) {
        const res = await apiRequestTextWithStatus('GET', trimmedPath);
        setRestStatus(res.status);
        setRestTookMs(performance.now() - t0);
        setRestResponse(res.text);
        setRestView('raw');
      } else {
        let bodyToSend: unknown = undefined;
        if (activeTab.restMethod !== 'GET' && activeTab.restMethod !== 'DELETE' && activeTab.restBody.trim()) {
          JSON.parse(activeTab.restBody);
          bodyToSend = activeTab.restBody;
        }
        const res = await apiRequestWithStatus<unknown>(activeTab.restMethod, trimmedPath, bodyToSend, { lossless: true });
        setRestStatus(res.status);
        setRestTookMs(performance.now() - t0);
        setRestParsedJson(res.data);
        setRestResponse(typeof res.data === 'string' ? res.data : stringifyJsonLossless(res.data, 2));
      }
    } catch (err) {
      setRestTookMs(performance.now() - t0);
      if (err instanceof ApiError) {
        setRestStatus(err.status);
        setRestError(`${err.status} ${err.code}${err.detail ? `: ${err.detail}` : ''}`);
        const errObj = { status: err.status, error: err.code, detail: err.detail };
        setRestParsedJson(errObj);
        setRestResponse(JSON.stringify(errObj, null, 2));
      } else {
        setRestError(err instanceof Error ? err.message : 'Request failed');
        setRestResponse('');
      }
    } finally {
      setRestRunning(false);
    }
  };

  const addTab = () => {
    if (tabs.length >= MAX_TABS) return;
    const nextTab = makeTab(tabs.length + 1, kind);
    const next = [...tabs, nextTab];
    setTabs(next);
    saveTabs(next);
    setActiveTabId(nextTab.id);
  };

  const closeTab = (id: string) => {
    if (tabs.length <= 1) return;
    const idx = tabs.findIndex((t) => t.id === id);
    const next = tabs.filter((t) => t.id !== id);
    setTabs(next);
    saveTabs(next);
    if (activeTabId === id) {
      setActiveTabId(next[Math.max(0, idx - 1)].id);
    }
  };

  const commitRename = () => {
    if (!renamingTabId) return;
    const trimmed = renameDraft.trim();
    if (trimmed) {
      setTabs((prev) => {
        const next = prev.map((t) => (t.id === renamingTabId ? { ...t, title: trimmed } : t));
        saveTabs(next);
        return next;
      });
    }
    setRenamingTabId(null);
  };

  const copyCurl = () => {
    if (!navigator.clipboard?.writeText) return;
    const cmd =
      activeTab.mode === 'dsl'
        ? buildCurlCommand('POST', '/v1/search', activeTab.dslText)
        : buildCurlCommand(
            activeTab.restMethod,
            activeTab.restPath,
            activeTab.restMethod === 'GET' || activeTab.restMethod === 'DELETE' ? undefined : activeTab.restBody,
          );
    void navigator.clipboard
      .writeText(cmd)
      .then(() => {
        setCopiedCurl(true);
        toast.info('Copied cURL command');
        setTimeout(() => setCopiedCurl(false), 1600);
      })
      .catch(() => {});
  };

  const copyRawResult = () => {
    if (!navigator.clipboard?.writeText) return;
    const raw = activeTab.mode === 'dsl' ? stringifyJsonLossless(searchResult, 2) : restResponse;
    void navigator.clipboard
      .writeText(raw)
      .then(() => {
        setCopiedRaw(true);
        toast.info('Copied response JSON');
        setTimeout(() => setCopiedRaw(false), 1600);
      })
      .catch(() => {});
  };

  return (
    <div className="console-shell">
      {/* SINGLE Sleek Toolbar */}
      <div className="console-toolbar">
        <div className="row" style={{ gap: 8 }}>
          <div className="segmented">
            <button type="button" className={activeTab.mode === 'dsl' ? 'active' : ''} onClick={() => updateActiveTab({ mode: 'dsl' })}>
              Search DSL
            </button>
            <button type="button" className={activeTab.mode === 'rest' ? 'active' : ''} onClick={() => updateActiveTab({ mode: 'rest' })}>
              REST
            </button>
          </div>

          {activeTab.mode === 'dsl' ? (
            <>
              {collections.length > 0 && (
                <select
                  id="qc-kind-sel"
                  name="console_kind"
                  aria-label="Target collection"
                  value={kind}
                  onChange={(e) => {
                    const next = e.target.value;
                    updateActiveTab({
                      kind: next,
                      dslText: JSON.stringify({ kinds: [next], query: 'match_all', source: true, limit: 20 }, null, 2),
                    });
                  }}
                  style={{ width: 165 }}
                >
                  {collections.map((c) => (
                    <option key={c.kind} value={c.kind}>{c.kind}</option>
                  ))}
                </select>
              )}
              <DropdownMenu
                items={templateMenuItems}
                align="left"
                triggerLabel="Query templates"
                trigger={<>Templates <ChevronDown size={12} /></>}
              />
            </>
          ) : (
            <DropdownMenu
              items={restPresetMenuItems}
              align="left"
              triggerLabel="REST endpoints"
              trigger={<>Endpoints <ChevronDown size={12} /></>}
            />
          )}
        </div>

        <div className="row" style={{ gap: 6 }}>
          {activeTab.mode === 'dsl' && (
            <button
              type="button"
              className={`btn btn-sm ${historyOpen ? 'btn-primary' : ''}`}
              onClick={() => setHistoryOpen((v) => !v)}
            >
              <History size={12} /> History
            </button>
          )}
          <button type="button" className="btn btn-sm" onClick={copyCurl}>
            {copiedCurl ? <Check size={12} /> : <Copy size={12} />} {copiedCurl ? 'Copied' : 'cURL'}
          </button>
          <button
            type="button"
            className="btn btn-primary btn-sm"
            disabled={activeTab.mode === 'dsl' ? searching : restRunning}
            onClick={() => void (activeTab.mode === 'dsl' ? runDsl() : runRest())}
          >
            <Play size={12} /> {(activeTab.mode === 'dsl' ? searching : restRunning) ? 'Running…' : 'Run (⌘↵)'}
          </button>
        </div>
      </div>

      {/* Collapsible History Drawer Strip */}
      {activeTab.mode === 'dsl' && historyOpen && (
        <div className="panel" style={{ marginBottom: 0 }}>
          <div className="panel-head">
            <h2>Saved &amp; Recent</h2>
            <div className="row" style={{ gap: 6 }}>
              <input
                id="qc-save-name"
                name="save_query_name"
                aria-label="Save query name"
                placeholder="Query name…"
                value={saveName}
                onChange={(e) => setSaveName(e.target.value)}
                style={{ width: 170, padding: '3px 8px' }}
              />
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => {
                  const entry: QueryHistoryEntry = {
                    id: `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
                    name: saveName.trim() || activeTab.title || `${kind} query`,
                    ts: Date.now(),
                    kind,
                    dsl: activeTab.dslText,
                  };
                  const next = [entry, ...saved].slice(0, 20);
                  setSaved(next);
                  saveJsonList(SAVED_KEY, next);
                  setSaveName('');
                  toast.success(`Saved "${entry.name}"`);
                }}
              >
                <Star size={12} /> Save
              </button>
              <button type="button" className="btn btn-ghost btn-icon" aria-label="Close history" onClick={() => setHistoryOpen(false)}>
                <X size={14} />
              </button>
            </div>
          </div>
          <div className="panel-body" style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12, maxHeight: 170, overflow: 'auto' }}>
            <div>
              <div className="kpi-label" style={{ marginBottom: 6 }}>Saved ({saved.length})</div>
              {saved.length === 0 ? (
                <div className="muted" style={{ fontSize: 12 }}>None saved</div>
              ) : (
                <div style={{ display: 'grid', gap: 5 }}>
                  {saved.map((item) => (
                    <div key={item.id} className="history-item">
                      <button type="button" className="history-load-btn" onClick={() => { updateActiveTab({ dslText: item.dsl, kind: item.kind }); setHistoryOpen(false); }}>
                        <strong>{item.name}</strong>
                        <span className="muted mono" style={{ fontSize: 11 }}>{item.kind}</span>
                      </button>
                      <button
                        type="button"
                        className="btn btn-ghost btn-icon"
                        aria-label="Delete saved query"
                        onClick={() => {
                          const next = saved.filter((s) => s.id !== item.id);
                          setSaved(next);
                          saveJsonList(SAVED_KEY, next);
                        }}
                      >
                        <Trash2 size={12} />
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>
            <div>
              <div className="kpi-label" style={{ marginBottom: 6 }}>Recent ({history.length})</div>
              {history.length === 0 ? (
                <div className="muted" style={{ fontSize: 12 }}>No runs yet</div>
              ) : (
                <div style={{ display: 'grid', gap: 5 }}>
                  {history.map((item) => (
                    <button
                      key={item.id}
                      type="button"
                      className="history-item history-load-btn"
                      onClick={() => { updateActiveTab({ dslText: item.dsl, kind: item.kind }); setHistoryOpen(false); }}
                    >
                      <span className="mono" style={{ fontSize: 11.5, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', maxWidth: 250 }}>
                        {item.dsl.replace(/\s+/g, ' ').slice(0, 64)}
                      </span>
                      <span className="muted tabular" style={{ fontSize: 11 }}>{item.hits ?? 0}</span>
                    </button>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* FULL-HEIGHT 50 / 50 SPLIT IDE */}
      <div className="console-split">
        {/* LEFT: MULTI-TAB REQUEST EDITOR */}
        <div className="console-pane">
          <div className="console-tab-bar" role="tablist" aria-label="Query tabs">
            {tabs.map((t) => {
              const isActive = t.id === activeTab.id;
              return (
                <div key={t.id} className={`console-tab ${isActive ? 'active' : ''}`}>
                  {renamingTabId === t.id ? (
                    <input
                      id={`qc-rename-${t.id}`}
                      name="tab_title"
                      aria-label="Rename tab"
                      className="console-tab-input"
                      autoFocus
                      value={renameDraft}
                      onChange={(e) => setRenameDraft(e.target.value)}
                      onBlur={commitRename}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') commitRename();
                        if (e.key === 'Escape') setRenamingTabId(null);
                      }}
                    />
                  ) : (
                    <button
                      type="button"
                      role="tab"
                      aria-selected={isActive}
                      className="console-tab-btn"
                      title="Double-click to rename"
                      onClick={() => setActiveTabId(t.id)}
                      onDoubleClick={() => {
                        setRenamingTabId(t.id);
                        setRenameDraft(t.title);
                      }}
                    >
                      {t.title}
                    </button>
                  )}
                  {tabs.length > 1 && (
                    <button
                      type="button"
                      className="console-tab-close"
                      aria-label={`Close ${t.title}`}
                      onClick={() => closeTab(t.id)}
                    >
                      <X size={11} />
                    </button>
                  )}
                </div>
              );
            })}
            {tabs.length < MAX_TABS && (
              <button
                type="button"
                className="console-tab-add"
                title="New query tab"
                aria-label="New query tab"
                onClick={addTab}
              >
                <Plus size={12} />
              </button>
            )}
          </div>

          {activeTab.mode === 'rest' && (
            <div className="panel-head" style={{ gap: 8 }}>
              <select
                id="qc-rest-method"
                name="rest_method"
                aria-label="HTTP method"
                className="mono"
                style={{ width: 92, flexShrink: 0 }}
                value={activeTab.restMethod}
                onChange={(e) => updateActiveTab({ restMethod: e.target.value as ConsoleTab['restMethod'] })}
              >
                <option value="GET">GET</option>
                <option value="POST">POST</option>
                <option value="PUT">PUT</option>
                <option value="PATCH">PATCH</option>
                <option value="DELETE">DELETE</option>
              </select>
              <input
                id="qc-rest-path"
                name="rest_path"
                aria-label="Endpoint path"
                className="mono"
                style={{ flex: 1, minWidth: 0 }}
                placeholder="/v1/collections"
                value={activeTab.restPath}
                onChange={(e) => updateActiveTab({ restPath: e.target.value })}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') {
                    e.preventDefault();
                    void runRest();
                  }
                }}
              />
            </div>
          )}

          {activeTab.mode === 'dsl' ? (
            <div style={{ flex: 1, minHeight: 0, display: 'flex', flexDirection: 'column' }}>
              <JsonCodeEditor
                id="wb-dsl-editor"
                ariaLabel="Burnish Query DSL JSON"
                value={activeTab.dslText}
                onChange={(next) => updateActiveTab({ dslText: next })}
                onRun={() => void runDsl()}
                schemaHints={schemaHints}
              />
            </div>
          ) : activeTab.restMethod === 'GET' || activeTab.restMethod === 'DELETE' ? (
            <div className="empty-state" style={{ margin: 'auto' }}>
              <span className="mono">{activeTab.restMethod} {activeTab.restPath}</span>
            </div>
          ) : (
            <div style={{ flex: 1, minHeight: 0, display: 'flex', flexDirection: 'column' }}>
              <JsonCodeEditor
                id="wb-rest-body"
                ariaLabel="REST JSON body"
                value={activeTab.restBody}
                onChange={(next) => updateActiveTab({ restBody: next })}
                onRun={() => void runRest()}
                schemaHints={schemaHints}
              />
            </div>
          )}
        </div>

        {/* RIGHT: RESPONSE */}
        <div className="console-pane">
          <div className="panel-head">
            <div className="row" style={{ gap: 8 }}>
              <h2>Response</h2>
              {activeTab.mode === 'dsl' && searchResult && (
                <>
                  <span className="badge badge-blue tabular">
                    {searchResult.count.toLocaleString()} {searchResult.total_relation ?? 'eq'}
                  </span>
                  {searchTookMs !== null && (
                    <span className="muted mono tabular" style={{ fontSize: 11.5 }}>{searchTookMs.toFixed(1)} ms</span>
                  )}
                </>
              )}
              {activeTab.mode === 'rest' && restStatus !== null && (
                <>
                  <span className={`badge ${restStatus >= 200 && restStatus < 300 ? 'badge-green' : 'badge-red'} mono`}>
                    {restStatus}
                  </span>
                  {restTookMs !== null && (
                    <span className="muted mono tabular" style={{ fontSize: 11.5 }}>{restTookMs.toFixed(1)} ms</span>
                  )}
                </>
              )}
            </div>

            <div className="row" style={{ gap: 6 }}>
              {((activeTab.mode === 'dsl' && searchResult) || (activeTab.mode === 'rest' && restResponse)) && (
                <button type="button" className="btn btn-ghost btn-icon" title="Copy response" aria-label="Copy response" onClick={copyRawResult}>
                  {copiedRaw ? <Check size={13} /> : <Copy size={13} />}
                </button>
              )}
              {activeTab.mode === 'dsl' ? (
                <div className="segmented">
                  <button type="button" className={dslView === 'hits' ? 'active' : ''} onClick={() => setDslView('hits')}>Hits</button>
                  <button type="button" className={dslView === 'tree' ? 'active' : ''} onClick={() => setDslView('tree')}>Tree</button>
                  <button type="button" className={dslView === 'raw' ? 'active' : ''} onClick={() => setDslView('raw')}>Raw</button>
                </div>
              ) : (
                restParsedJson !== undefined && (
                  <div className="segmented">
                    <button type="button" className={restView === 'tree' ? 'active' : ''} onClick={() => setRestView('tree')}>Tree</button>
                    <button type="button" className={restView === 'raw' ? 'active' : ''} onClick={() => setRestView('raw')}>Raw</button>
                  </div>
                )
              )}
            </div>
          </div>

          <div className="console-pane-scroll">
            {activeTab.mode === 'dsl' ? (
              <>
                {searchError && <div className="alert alert-error">{searchError}</div>}
                {!searchResult && !searchError ? (
                  <div className="empty-state">
                    <span className="muted">Press <span className="kbd">⌘↵</span> to run</span>
                  </div>
                ) : searchResult && dslView === 'raw' ? (
                  <pre className="code-box" style={{ maxHeight: 'none' }}>{stringifyJsonLossless(searchResult, 2)}</pre>
                ) : searchResult && dslView === 'tree' ? (
                  <JsonTreeView data={searchResult} defaultExpandDepth={2} />
                ) : (
                  searchResult && (
                    <div style={{ display: 'grid', gap: 10 }}>
                      {searchResult.aggs && Object.keys(searchResult.aggs).length > 0 && (
                        <div className="hit-card">
                          <div className="hit-card-head">
                            <span className="badge badge-blue mono">aggs</span>
                            <span className="muted" style={{ fontSize: 11.5 }}>{Object.keys(searchResult.aggs).length} aggregate(s)</span>
                          </div>
                          <pre className="code-box" style={{ maxHeight: 200 }}>{stringifyJsonLossless(searchResult.aggs, 2)}</pre>
                        </div>
                      )}
                      {searchResult.aggregates && searchResult.aggregates.length > 0 && (
                        <div className="hit-card">
                          <div className="hit-card-head">
                            <span className="badge badge-blue mono">aggregates</span>
                            <span className="muted" style={{ fontSize: 11.5 }}>{searchResult.aggregates.length} aggregate(s)</span>
                          </div>
                          <pre className="code-box" style={{ maxHeight: 200 }}>{stringifyJsonLossless(searchResult.aggregates, 2)}</pre>
                        </div>
                      )}
                      {searchResult.suggestions && searchResult.suggestions.length > 0 && (
                        <div className="hit-card">
                          <div className="hit-card-head">
                            <span className="badge badge-blue mono">suggestions</span>
                            <span className="muted" style={{ fontSize: 11.5 }}>{searchResult.suggestions.length} group(s)</span>
                          </div>
                          <pre className="code-box" style={{ maxHeight: 200 }}>{stringifyJsonLossless(searchResult.suggestions, 2)}</pre>
                        </div>
                      )}
                      {searchResult.hits.length === 0 && (
                        <div className="empty-state">
                          {searchResult.count > 0
                            ? `0 hits returned (${searchResult.count.toLocaleString()} matching documents)`
                            : '0 matching documents'}
                        </div>
                      )}
                      {searchResult.hits.map((hit) => {
                        const hk = hitKeyString(hit);
                        const displayKey = hit.key ?? hit.key_hex ?? '(unknown)';
                        const isOpen = !!expandedExplain[hk];
                        const srcRefs = (hit._source?.references && typeof hit._source.references === 'object'
                          ? hit._source.references
                          : {}) as Record<string, Array<{ kind: string; key: string }>>;
                        const refEntries = Object.entries(srcRefs).filter(([, arr]) => Array.isArray(arr) && arr.length > 0);
                        const linkEntries = hit.links ? Object.entries(hit.links).filter(([, arr]) => Array.isArray(arr) && arr.length > 0) : [];

                        return (
                          <div key={hk} className="hit-card">
                            <div className="hit-card-head">
                              <div className="row" style={{ gap: 6 }}>
                                <span className="badge badge-blue mono">{hit.kind}</span>
                                <button
                                  type="button"
                                  className="matrix-kind-btn mono"
                                  onClick={() => onOpenRefDoc({ kind: hit.kind, key: displayKey })}
                                >
                                  {displayKey}
                                </button>
                              </div>
                              <span className="muted mono tabular" style={{ fontSize: 11.5 }}>{Number(hit.score).toFixed(4)}</span>
                            </div>

                            {hit.values && (
                              <div className="row" style={{ gap: 6, flexWrap: 'wrap', fontSize: 12 }}>
                                {Array.isArray(hit.values)
                                  ? hit.values.map((v, vi) => (
                                      <span key={vi} className="badge mono">[{vi}] {String(v)}</span>
                                    ))
                                  : Object.entries(hit.values).map(([vk, vv]) => (
                                      <span key={vk} className="badge mono">{vk}: {String(vv)}</span>
                                    ))}
                              </div>
                            )}

                            {hit.highlight && Object.keys(hit.highlight).length > 0 && (
                              <div style={{ background: 'var(--bg-surface)', border: '1px solid var(--border)', borderRadius: 5, padding: '6px 10px', fontSize: 12.5 }}>
                                {Object.entries(hit.highlight).map(([field, passages]) => (
                                  <div key={field} style={{ marginBottom: 2 }}>
                                    <span className="mono muted" style={{ fontSize: 11, marginRight: 6 }}>{field}:</span>
                                    {passages.map((p, pi) => (
                                      <span key={pi} style={{ marginRight: 8 }}><HighlightText html={p.html} /></span>
                                    ))}
                                  </div>
                                ))}
                              </div>
                            )}

                            {hit.inner_hits && Object.keys(hit.inner_hits).length > 0 && (
                              <div className="inner-hits-box">
                                {Object.entries(hit.inner_hits).map(([gname, grp]) => (
                                  <div key={gname} style={{ marginBottom: 4 }}>
                                    <div className="row" style={{ gap: 6, marginBottom: 3 }}>
                                      <span className="badge badge-blue mono">inner_hits:{gname}</span>
                                      <span className="muted" style={{ fontSize: 11 }}>{grp.hits.length} / {grp.total} matched</span>
                                    </div>
                                    <div style={{ display: 'grid', gap: 4 }}>
                                      {grp.hits.map((ih, idx) => (
                                        <div key={`${ih.offset}:${ih.row_index ?? idx}`} className="mono" style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>
                                          <span className="muted">
                                            #{ih.offset}
                                            {ih.row_index !== undefined ? ` (row ${ih.row_index})` : ''}
                                          </span>{' '}
                                          {stringifyJsonLossless(ih._source ?? ih.sort ?? ih)}
                                        </div>
                                      ))}
                                    </div>
                                  </div>
                                ))}
                              </div>
                            )}

                            {linkEntries.length > 0 && (
                              <div className="row" style={{ gap: 5, flexWrap: 'wrap' }}>
                                {linkEntries.map(([alias, targets]) =>
                                  targets.map((t, idx) => (
                                    <button
                                      key={`inc:${alias}:${t.kind}:${t.key}:${idx}`}
                                      type="button"
                                      className="ref-link-chip"
                                      onClick={() => onOpenRefDoc({ kind: t.kind, key: t.key })}
                                    >
                                      <Link2 size={10} /> include.{alias} → {t.kind}/{t.key}
                                    </button>
                                  )),
                                )}
                              </div>
                            )}

                            {refEntries.length > 0 && (
                              <div className="row" style={{ gap: 5, flexWrap: 'wrap' }}>
                                {refEntries.map(([rName, targets]) =>
                                  targets.map((t, idx) => (
                                    <button
                                      key={`${rName}:${t.kind}:${t.key}:${idx}`}
                                      type="button"
                                      className="ref-link-chip"
                                      onClick={() => onOpenRefDoc({ kind: t.kind, key: t.key })}
                                    >
                                      <Link2 size={10} /> {rName} → {t.key}
                                    </button>
                                  )),
                                )}
                              </div>
                            )}

                            {hit._source && (
                              <pre className="code-box" style={{ maxHeight: 185 }}>
                                {formatSourceCompact(hit._source)}
                              </pre>
                            )}

                            {hit.explanation && (
                              <div>
                                <button
                                  type="button"
                                  className="btn btn-ghost btn-sm"
                                  style={{ padding: '2px 6px' }}
                                  onClick={() => setExpandedExplain((p) => ({ ...p, [hk]: !p[hk] }))}
                                >
                                  {isOpen ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
                                  BM25 Explain ({Number(hit.explanation.value).toFixed(4)})
                                </button>
                                {isOpen && (
                                  <div style={{ marginTop: 6 }}>
                                    <ExplainTree node={hit.explanation} />
                                  </div>
                                )}
                              </div>
                            )}
                          </div>
                        );
                      })}
                      {searchResult.included && Object.keys(searchResult.included).length > 0 && (
                        <div className="hit-card">
                          <div className="hit-card-head">
                            <span className="badge badge-blue mono">included</span>
                            <span className="muted" style={{ fontSize: 11.5 }}>{Object.keys(searchResult.included).join(', ')}</span>
                          </div>
                          <pre className="code-box" style={{ maxHeight: 200 }}>{stringifyJsonLossless(searchResult.included, 2)}</pre>
                        </div>
                      )}
                    </div>
                  )
                )}
              </>
            ) : (
              <>
                {restError && <div className="alert alert-error">{restError}</div>}
                {!restResponse && !restError ? (
                  <div className="empty-state">
                    <span className="muted">Press <span className="kbd">⌘↵</span> to send</span>
                  </div>
                ) : restParsedJson !== undefined && restView === 'tree' ? (
                  <JsonTreeView data={restParsedJson} defaultExpandDepth={2} />
                ) : (
                  <pre className="code-box" style={{ maxHeight: 'none' }}>{restResponse}</pre>
                )}
              </>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
