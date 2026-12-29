import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { RefreshCw, X, Grid3X3, Table2, Sparkles, Activity, Copy, Check, Search } from 'lucide-react';
import { ApiError, apiRequest, apiRequestText, formatBytes } from '../api/client';
import type { ClusterNodeStats, ClusterOverview } from '../api/types';
import { Drawer } from '../components/Drawer';
import { useToast } from '../components/ToastContext';
import {
  MetricsTrendChart,
  appendMetricsSample,
  clearMetricsRing,
  loadMetricsRing,
  type MetricsSample,
} from '../components/cluster/MetricsTrendChart';
import { ShardMatrix } from '../components/cluster/ShardMatrix';

interface ClusterPageProps {
  onOverview?: (ov: ClusterOverview) => void;
  onOpenCollection?: (kind: string) => void;
  onOpenShards?: () => void;
  onOpenDemoLoader?: () => void;
  canManageSchema?: boolean;
}

const AUTO_REFRESH_KEY = 'burnish_cluster_autorefresh';

function diskStageBadge(stage: string): string {
  if (stage === 'flood' || stage === 'flood_stage') return 'badge-red';
  if (stage === 'warning' || stage === 'high' || stage === 'low') return 'badge-yellow';
  return 'badge-green';
}

function nodeHeapSegments(n: ClusterNodeStats) {
  const totalLimit = Math.max(1, n.memory.data_limit + n.memory.control_limit + n.memory.native_limit);
  const totalUsed = n.memory.data_used + n.memory.control_used + n.memory.native_used;
  const totalPct = Math.min(100, Math.round((totalUsed / totalLimit) * 100));
  const dataPct = Math.min(100, (n.memory.data_used / totalLimit) * 100);
  const ctrlPct = Math.min(100 - dataPct, (n.memory.control_used / totalLimit) * 100);
  const natPct = Math.min(100 - dataPct - ctrlPct, (n.memory.native_used / totalLimit) * 100);
  return { totalUsed, totalLimit, totalPct, dataPct, ctrlPct, natPct };
}

export const ClusterPage: React.FC<ClusterPageProps> = ({
  onOverview,
  onOpenCollection,
  onOpenShards,
  onOpenDemoLoader,
  canManageSchema,
}) => {
  const toast = useToast();
  const [data, setData] = useState<ClusterOverview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [shardView, setShardView] = useState<'matrix' | 'table'>('matrix');
  const [shardQuery, setShardQuery] = useState('');
  const [unhealthyOnly, setUnhealthyOnly] = useState(false);
  const [selectedNodeId, setSelectedNodeId] = useState<number | null>(null);
  const [metricsRing, setMetricsRing] = useState<MetricsSample[]>(() => loadMetricsRing());

  // Prometheus /metrics Inspector Drawer
  const [promOpen, setPromOpen] = useState(false);
  const [promTarget, setPromTarget] = useState<'cluster' | 'gateway'>('cluster');
  const [promRaw, setPromRaw] = useState('');
  const [promFilter, setPromFilter] = useState('');
  const [promLoading, setPromLoading] = useState(false);
  const [promErr, setPromErr] = useState<string | null>(null);
  const [promCopied, setPromCopied] = useState(false);
  const [autoRefresh, setAutoRefresh] = useState<boolean>(() => {
    try {
      return localStorage.getItem(AUTO_REFRESH_KEY) !== '0';
    } catch {
      return true;
    }
  });

  const toggleAutoRefresh = (checked: boolean) => {
    setAutoRefresh(checked);
    try {
      localStorage.setItem(AUTO_REFRESH_KEY, checked ? '1' : '0');
    } catch {
      // ignore
    }
  };

  const load = useCallback(async () => {
    try {
      const res = await apiRequest<ClusterOverview>('GET', '/v1/admin/cluster', undefined, { lossless: true });
      setData(res);
      setMetricsRing(appendMetricsSample(res));
      setError(null);
      onOverview?.(res);
    } catch (err) {
      setError(err instanceof ApiError ? `${err.code}${err.detail ? `: ${err.detail}` : ''}` : 'Failed to load cluster overview');
    } finally {
      setLoading(false);
    }
  }, [onOverview]);

  const loadPromMetrics = useCallback(async (target: 'cluster' | 'gateway') => {
    setPromLoading(true);
    setPromErr(null);
    const path = target === 'cluster' ? '/v1/cluster/metrics' : '/metrics';
    try {
      const text = await apiRequestText('GET', path);
      setPromRaw(text);
    } catch (err) {
      setPromRaw('');
      setPromErr(err instanceof ApiError ? `${err.status} ${err.code}${err.detail ? `: ${err.detail}` : ''}` : 'Failed to fetch metrics');
    } finally {
      setPromLoading(false);
    }
  }, []);

  useEffect(() => {
    if (promOpen) void loadPromMetrics(promTarget);
  }, [promOpen, promTarget, loadPromMetrics]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (!autoRefresh) return;
    const id = setInterval(() => void load(), 5000);
    return () => clearInterval(id);
  }, [autoRefresh, load]);

  const totalDocs = useMemo(() => (data ? data.shards.reduce((acc, s) => acc + s.live_docs, 0) : 0), [data]);
  const liveNodes = useMemo(() => (data ? data.nodes.filter((n) => n.alive).length : 0), [data]);
  const fencedShards = useMemo(() => (data ? data.shards.filter((s) => s.fenced).length : 0), [data]);
  const unhealthyCount = useMemo(
    () => (data ? data.shards.filter((s) => s.fenced || s.frozen || s.leader <= 0).length : 0),
    [data],
  );
  const filteredShards = useMemo(() => {
    if (!data) return [];
    const q = shardQuery.trim().toLowerCase();
    return data.shards.filter((s) => {
      if (unhealthyOnly && !s.fenced && !s.frozen && s.leader > 0) return false;
      if (q && !s.kind.toLowerCase().includes(q) && !String(s.shard_id).includes(q)) return false;
      return true;
    });
  }, [data, shardQuery, unhealthyOnly]);

  const filteredPromLines = useMemo(() => {
    if (!promRaw) return '';
    const q = promFilter.trim().toLowerCase();
    if (!q) return promRaw;
    return promRaw
      .split('\n')
      .filter((line) => line.toLowerCase().includes(q))
      .join('\n');
  }, [promRaw, promFilter]);

  const avgSearchP50 = useMemo(() => {
    if (!data || data.nodes.length === 0) return 0;
    return data.nodes.reduce((acc, n) => acc + n.latency.search.p50_ms, 0) / data.nodes.length;
  }, [data]);

  const inspectedNode = useMemo(
    () => (data && selectedNodeId !== null ? data.nodes.find((n) => n.node_id === selectedNodeId) ?? null : null),
    [data, selectedNodeId],
  );

  return (
    <div>
      <div className="page-header">
        <h1>Overview</h1>
        <div className="row" style={{ gap: 8 }}>
          <label htmlFor="cluster-auto-refresh" className="row" style={{ fontSize: 12, color: 'var(--text-secondary)', cursor: 'pointer', gap: 5 }}>
            <input
              id="cluster-auto-refresh"
              name="auto_refresh"
              type="checkbox"
              checked={autoRefresh}
              onChange={(e) => toggleAutoRefresh(e.target.checked)}
            />
            Live (5s)
          </label>
          <button type="button" className="btn btn-sm" onClick={() => setPromOpen(true)}>
            <Activity size={12} /> Metrics
          </button>
          <button type="button" className="btn btn-sm" onClick={() => void load()}>
            <RefreshCw size={12} /> Refresh
          </button>
          {canManageSchema && onOpenDemoLoader && (
            <button type="button" className="btn btn-sm" onClick={onOpenDemoLoader}>
              <Sparkles size={12} /> Demo Data
            </button>
          )}
        </div>
      </div>

      {error && (
        <div className="alert alert-error">
          <span>{error}</span>
          <button type="button" className="alert-dismiss" onClick={() => setError(null)} aria-label="Dismiss">
            <X size={14} />
          </button>
        </div>
      )}

      {loading && !data ? (
        <div className="panel"><div className="empty-state">Loading…</div></div>
      ) : (
        data && (
          <>
            <div className="kpi-strip">
              <div className="kpi-card">
                <div className="kpi-label">Cluster Health</div>
                <div className="kpi-value">
                  <span
                    className={`badge ${
                      data.status === 'green' ? 'badge-green' : data.status === 'yellow' ? 'badge-yellow' : 'badge-red'
                    }`}
                  >
                    {data.status.toUpperCase()}
                  </span>
                  <span className="tabular" style={{ fontSize: 15, fontWeight: 500, color: 'var(--text-secondary)' }}>
                    {liveNodes}/{data.nodes.length}
                  </span>
                </div>
              </div>

              <div className="kpi-card">
                <div className="kpi-label">Shards</div>
                <div className="kpi-value tabular">
                  {data.shards.length}
                  {fencedShards > 0 && <span className="badge badge-red">{fencedShards} fenced</span>}
                </div>
              </div>

              <div className="kpi-card">
                <div className="kpi-label">Documents</div>
                <div className="kpi-value tabular">{totalDocs.toLocaleString()}</div>
              </div>

              <div className="kpi-card">
                <div className="kpi-label">Search p50</div>
                <div className="kpi-value tabular">{avgSearchP50.toFixed(2)} ms</div>
              </div>
            </div>

            <MetricsTrendChart
              samples={metricsRing}
              onClear={() => {
                clearMetricsRing();
                setMetricsRing([]);
              }}
            />

            <div className="panel" style={{ marginBottom: 16 }}>
              <div className="panel-head">
                <h2>Nodes ({data.nodes.length})</h2>
                <div className="row" style={{ gap: 10, fontSize: 11.5, color: 'var(--text-secondary)' }}>
                  <span><i className="legend-dot" style={{ background: 'var(--pool-data)' }} />Data</span>
                  <span><i className="legend-dot" style={{ background: 'var(--pool-ctrl)' }} />Control</span>
                  <span><i className="legend-dot" style={{ background: 'var(--pool-native)' }} />Native</span>
                </div>
              </div>
              <div className="table-wrap">
                <table className="data-table spacious-table">
                  <thead>
                    <tr>
                      <th>Node</th>
                      <th>Status</th>
                      <th style={{ minWidth: 220 }}>Memory</th>
                      <th style={{ minWidth: 130 }}>Disk</th>
                      <th>Search p50</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.nodes.map((n) => {
                      const heap = nodeHeapSegments(n);
                      const diskPct =
                        n.disk.limit_bytes > 0
                          ? Math.min(100, Math.round((n.disk.used_bytes / n.disk.limit_bytes) * 100))
                          : 0;
                      return (
                        <tr
                          key={n.node_id}
                          className="clickable"
                          onClick={() => setSelectedNodeId(n.node_id)}
                        >
                          <td className="nowrap">
                            <div className="row" style={{ gap: 6 }}>
                              <strong>Node {n.node_id}</strong>
                              {n.node_id === data.meta_leader && <span className="badge badge-blue">Meta Leader</span>}
                            </div>
                          </td>
                          <td className="nowrap">
                            <span
                              className={`badge ${
                                !n.alive ? 'badge-red' : n.draining ? 'badge-yellow' : n.ready ? 'badge-green' : 'badge-yellow'
                              }`}
                            >
                              {!n.alive ? 'DOWN' : n.draining ? 'DRAINING' : n.ready ? 'READY' : 'SYNCING'}
                            </span>
                          </td>
                          <td>
                            <div className="row" style={{ justifyContent: 'space-between', fontSize: 12, marginBottom: 4 }}>
                              <span className="mono tabular">{formatBytes(heap.totalUsed)} / {formatBytes(heap.totalLimit)}</span>
                              <span className="muted tabular">{heap.totalPct}%</span>
                            </div>
                            <div className="stacked-bar">
                              <div className="stacked-seg-data" style={{ width: `${heap.dataPct}%` }} />
                              <div className="stacked-seg-ctrl" style={{ width: `${heap.ctrlPct}%` }} />
                              <div className="stacked-seg-native" style={{ width: `${heap.natPct}%` }} />
                            </div>
                          </td>
                          <td>
                            <div className="row" style={{ gap: 6 }}>
                              <span className={`badge ${diskStageBadge(n.disk.stage)}`}>{n.disk.stage}</span>
                              <span className="muted mono tabular" style={{ fontSize: 12 }}>{diskPct}%</span>
                            </div>
                          </td>
                          <td className="mono tabular nowrap">
                            <strong>{n.latency.search.p50_ms.toFixed(2)} ms</strong>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="panel">
              <div className="panel-head" style={{ flexWrap: 'wrap', gap: 10 }}>
                <div className="row" style={{ gap: 10, flexWrap: 'wrap' }}>
                  <h2>Shard Allocation ({filteredShards.length}{filteredShards.length !== data.shards.length ? ` / ${data.shards.length}` : ''})</h2>
                  {data.shards.length > 0 && (
                    <>
                      <div style={{ position: 'relative' }}>
                        <Search size={12} className="muted" style={{ position: 'absolute', left: 8, top: '50%', transform: 'translateY(-50%)', pointerEvents: 'none' }} />
                        <input
                          id="ov-shard-filter"
                          name="shard_filter"
                          aria-label="Filter shards by collection or ID"
                          placeholder="Filter collection…"
                          value={shardQuery}
                          onChange={(e) => setShardQuery(e.target.value)}
                          style={{ width: 160, padding: '3px 8px 3px 25px', fontSize: 12 }}
                        />
                      </div>
                      <button
                        type="button"
                        className={`filter-pill ${unhealthyOnly ? 'active' : ''}`}
                        onClick={() => setUnhealthyOnly((v) => !v)}
                      >
                        Unhealthy ({unhealthyCount})
                      </button>
                    </>
                  )}
                </div>
                <div className="segmented">
                  <button
                    type="button"
                    className={shardView === 'matrix' ? 'active' : ''}
                    onClick={() => setShardView('matrix')}
                  >
                    <Grid3X3 size={12} style={{ verticalAlign: -2, marginRight: 4 }} />Matrix
                  </button>
                  <button
                    type="button"
                    className={shardView === 'table' ? 'active' : ''}
                    onClick={() => setShardView('table')}
                  >
                    <Table2 size={12} style={{ verticalAlign: -2, marginRight: 4 }} />Table
                  </button>
                </div>
              </div>

              {shardView === 'matrix' ? (
                <ShardMatrix
                  nodes={data.nodes}
                  shards={filteredShards}
                  metaLeader={data.meta_leader}
                  emptyMessage={data.shards.length === 0 ? 'No collections yet' : 'No matching shards'}
                  onOpenCollection={onOpenCollection}
                  onOpenShards={onOpenShards}
                />
              ) : filteredShards.length === 0 ? (
                <div className="empty-state"><strong>{data.shards.length === 0 ? 'No shards allocated' : 'No matching shards'}</strong></div>
              ) : (
                <div className="table-wrap">
                  <table className="data-table spacious-table">
                    <thead>
                      <tr>
                        <th>Shard</th>
                        <th>Collection</th>
                        <th>Leader</th>
                        <th>Voters</th>
                        <th>Docs</th>
                        <th>Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredShards.map((s) => (
                        <tr key={s.shard_id}>
                          <td className="mono tabular">#{s.shard_id}</td>
                          <td>
                            {onOpenCollection ? (
                              <button type="button" className="matrix-kind-btn" onClick={() => onOpenCollection(s.kind)}>
                                {s.kind}
                              </button>
                            ) : (
                              s.kind
                            )}
                          </td>
                          <td><span className="badge badge-blue">Node {s.leader}</span></td>
                          <td className="mono">[{s.voters.join(', ')}]</td>
                          <td className="tabular">{s.live_docs.toLocaleString()}</td>
                          <td>
                            {s.fenced ? (
                              <span className="badge badge-red">FENCED</span>
                            ) : s.frozen ? (
                              <span className="badge badge-yellow">FROZEN</span>
                            ) : (
                              <span className="badge badge-green">HEALTHY</span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            {/* Node Detail Inspector Drawer */}
            <Drawer
              open={inspectedNode !== null}
              width={460}
              title={inspectedNode ? `Node ${inspectedNode.node_id}` : 'Node'}
              subtitle={inspectedNode ? `${inspectedNode.endpoint || inspectedNode.peer_addr || 'local'} · meta idx ${inspectedNode.meta_applied_index}` : undefined}
              onClose={() => setSelectedNodeId(null)}
            >
              {inspectedNode && (() => {
                const heap = nodeHeapSegments(inspectedNode);
                const cpuSec = ((inspectedNode.cpu.user_us + inspectedNode.cpu.sys_us) / 1_000_000).toFixed(2);
                return (
                  <div style={{ display: 'grid', gap: 16 }}>
                    <div className="table-wrap" style={{ border: '1px solid var(--border)', borderRadius: 6 }}>
                      <table className="data-table">
                        <tbody>
                          <tr><td className="muted">State</td><td><strong>{!inspectedNode.alive ? 'DOWN' : inspectedNode.draining ? 'DRAINING' : inspectedNode.ready ? 'READY' : 'SYNCING'}</strong></td></tr>
                          <tr><td className="muted">Shards</td><td className="tabular">{inspectedNode.mounted_shards} mounted · {inspectedNode.fenced_shards} fenced</td></tr>
                          <tr><td className="muted">Live Docs</td><td className="tabular">{inspectedNode.live_docs.toLocaleString()}</td></tr>
                          <tr><td className="muted">Process RSS</td><td className="mono tabular">{formatBytes(inspectedNode.rss_bytes)}</td></tr>
                          <tr><td className="muted">CPU Time</td><td className="mono tabular">{cpuSec} s</td></tr>
                          <tr><td className="muted">Search Latency</td><td className="mono tabular">p50 {inspectedNode.latency.search.p50_ms.toFixed(2)} ms · p95 {inspectedNode.latency.search.p95_ms.toFixed(2)} ms ({inspectedNode.latency.search.count})</td></tr>
                          <tr><td className="muted">Write Latency</td><td className="mono tabular">p50 {inspectedNode.latency.write.p50_ms.toFixed(2)} ms · p95 {inspectedNode.latency.write.p95_ms.toFixed(2)} ms ({inspectedNode.latency.write.count})</td></tr>
                          <tr><td className="muted">Disk Usage</td><td className="mono tabular">{formatBytes(inspectedNode.disk.used_bytes)} / {formatBytes(inspectedNode.disk.limit_bytes)} ({inspectedNode.disk.stage})</td></tr>
                        </tbody>
                      </table>
                    </div>

                    <div>
                      <div className="kpi-label" style={{ marginBottom: 8 }}>Unified Heap Pool ({heap.totalPct}%)</div>
                      <div className="stacked-bar" style={{ marginBottom: 10 }}>
                        <div className="stacked-seg-data" style={{ width: `${heap.dataPct}%` }} />
                        <div className="stacked-seg-ctrl" style={{ width: `${heap.ctrlPct}%` }} />
                        <div className="stacked-seg-native" style={{ width: `${heap.natPct}%` }} />
                      </div>
                      <div className="table-wrap" style={{ border: '1px solid var(--border)', borderRadius: 6 }}>
                        <table className="data-table">
                          <tbody>
                            <tr><td><i className="legend-dot" style={{ background: 'var(--pool-data)' }} />Data</td><td className="mono tabular">{formatBytes(inspectedNode.memory.data_used)}</td></tr>
                            <tr><td><i className="legend-dot" style={{ background: 'var(--pool-ctrl)' }} />Control</td><td className="mono tabular">{formatBytes(inspectedNode.memory.control_used)}</td></tr>
                            <tr><td><i className="legend-dot" style={{ background: 'var(--pool-native)' }} />Native</td><td className="mono tabular">{formatBytes(inspectedNode.memory.native_used)}</td></tr>
                            <tr><td><strong>Total Limit</strong></td><td className="mono tabular"><strong>{formatBytes(heap.totalLimit)}</strong></td></tr>
                          </tbody>
                        </table>
                      </div>
                    </div>
                  </div>
                );
              })()}
            </Drawer>

            {/* Prometheus /metrics Inspector Drawer */}
            <Drawer
              open={promOpen}
              width={620}
              title="Prometheus Metrics"
              subtitle={promTarget === 'cluster' ? 'GET /v1/cluster/metrics (Node OpenMetrics)' : 'GET /metrics (HTTP Gateway)'}
              onClose={() => setPromOpen(false)}
              footer={
                <div className="row" style={{ justifyContent: 'space-between', width: '100%' }}>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => {
                      const url = `${window.location.origin}${promTarget === 'cluster' ? '/v1/cluster/metrics' : '/metrics'}`;
                      void navigator.clipboard?.writeText(url).then(() => {
                        setPromCopied(true);
                        toast.info(`Copied ${url}`);
                        setTimeout(() => setPromCopied(false), 1500);
                      }).catch(() => {});
                    }}
                  >
                    {promCopied ? <Check size={12} /> : <Copy size={12} />} Copy Scrape URL
                  </button>
                  <button type="button" className="btn btn-sm" disabled={promLoading} onClick={() => void loadPromMetrics(promTarget)}>
                    <RefreshCw size={12} /> Refresh
                  </button>
                </div>
              }
            >
              <div className="row" style={{ justifyContent: 'space-between', gap: 10, marginBottom: 12, flexWrap: 'wrap' }}>
                <div className="segmented">
                  <button type="button" className={promTarget === 'cluster' ? 'active' : ''} onClick={() => setPromTarget('cluster')}>
                    Cluster Node
                  </button>
                  <button type="button" className={promTarget === 'gateway' ? 'active' : ''} onClick={() => setPromTarget('gateway')}>
                    HTTP Gateway
                  </button>
                </div>
                <input
                  id="prom-metrics-filter"
                  name="prom_filter"
                  aria-label="Filter Prometheus metric lines"
                  placeholder="Filter metric (e.g. latency, heap, raft)…"
                  value={promFilter}
                  onChange={(e) => setPromFilter(e.target.value)}
                  style={{ flex: 1, minWidth: 180 }}
                />
              </div>

              {promErr && <div className="alert alert-error">{promErr}</div>}

              {promLoading && !promRaw ? (
                <div className="empty-state">Loading metrics…</div>
              ) : (
                <pre className="code-box" style={{ maxHeight: 'calc(100vh - 230px)', fontSize: 11.5 }}>
                  {filteredPromLines || '# No matching metrics'}
                </pre>
              )}
            </Drawer>
          </>
        )
      )}
    </div>
  );
};
