import React, { useMemo, useState } from 'react';
import {
  Activity,
  ChevronDown,
  ChevronRight,
  Copy,
  Check,
  RefreshCw,
  HardDriveDownload,
  RotateCcw,
  Layers,
  ArrowRightLeft,
  Users,
  FileCode2,
  DatabaseZap,
} from 'lucide-react';
import { formatTimestampMs } from '../../api/client';
import type { JobEntry } from '../../api/types';

interface JobsTabProps {
  jobs: JobEntry[];
  loading: boolean;
  autoRefresh: boolean;
  canCancelSchema: boolean;
  canCancelLayout: boolean;
  canCancelByQuery: boolean;
  onToggleAutoRefresh: (next: boolean) => void;
  onRefresh: () => void;
  onCancelJob: (j: JobEntry) => Promise<void>;
}

interface JobTypeMeta {
  label: string;
  group: 'schema' | 'backup_restore' | 'topology' | 'by_query';
  icon: React.ReactNode;
}

const JOB_META: Record<string, JobTypeMeta> = {
  schema: { label: 'Schema', group: 'schema', icon: <FileCode2 size={12} /> },
  backup: { label: 'Backup', group: 'backup_restore', icon: <HardDriveDownload size={12} /> },
  restore: { label: 'Restore', group: 'backup_restore', icon: <RotateCcw size={12} /> },
  layout: { label: 'Shard Layout', group: 'topology', icon: <Layers size={12} /> },
  owner: { label: 'Leader Transfer', group: 'topology', icon: <ArrowRightLeft size={12} /> },
  membership: { label: 'Quorum', group: 'topology', icon: <Users size={12} /> },
  by_query: { label: 'Bulk Query', group: 'by_query', icon: <DatabaseZap size={12} /> },
};

function getJobMeta(type: string): JobTypeMeta {
  return JOB_META[type] ?? { label: type, group: 'topology', icon: <Activity size={12} /> };
}

function isFailedPhase(phase: string, decision?: string, terminal?: boolean): boolean {
  const p = phase.toLowerCase();
  const d = (decision ?? '').toLowerCase();
  if (p === 'failed' || p === 'aborted' || p === 'aborted_conflict' || p === 'cancelled' || p === 'rejected' || p === 'timed_out') {
    return true;
  }
  if (terminal && d && d !== 'accepted' && d !== 'ok' && d !== 'succeeded' && d !== 'completed') return true;
  return d === 'rejected' || d === 'aborted';
}

function phaseBadgeClass(phase: string, terminal: boolean, decision?: string): string {
  if (isFailedPhase(phase, decision, terminal)) return 'badge-red';
  if (!terminal) return 'badge-yellow';
  return 'badge-green';
}

function isUnixMs(v?: number): boolean {
  return typeof v === 'number' && v >= 1_000_000_000_000;
}

function formatJobSpan(j: JobEntry): string {
  if (isUnixMs(j.started) && isUnixMs(j.completed) && j.completed >= j.started) {
    const diff = j.completed - j.started;
    if (diff < 1000) return `${diff} ms`;
    if (diff < 60_000) return `${(diff / 1000).toFixed(2)} s`;
    return `${Math.floor(diff / 60_000)}m ${Math.round((diff % 60_000) / 1000)}s`;
  }
  if (!j.terminal) return 'running';
  if (j.started > 0 && j.completed >= j.started) {
    return j.completed === j.started ? `idx #${j.started}` : `idx #${j.started} → #${j.completed}`;
  }
  return '—';
}

function formatJobPoint(v?: number): string {
  if (!v || v <= 0) return '—';
  if (isUnixMs(v)) return formatTimestampMs(v);
  return `Meta idx #${v}`;
}

type FilterKey = 'all' | 'running' | 'schema' | 'backup_restore' | 'topology' | 'by_query';

export const JobsTab: React.FC<JobsTabProps> = ({
  jobs,
  loading,
  autoRefresh,
  canCancelSchema,
  canCancelLayout,
  canCancelByQuery,
  onToggleAutoRefresh,
  onRefresh,
  onCancelJob,
}) => {
  const [filter, setFilter] = useState<FilterKey>('all');
  const [expandedKey, setExpandedKey] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [cancellingKey, setCancellingKey] = useState<string | null>(null);

  const stats = useMemo(() => {
    let running = 0;
    let succeeded = 0;
    let failed = 0;
    for (const j of jobs) {
      if (!j.terminal) running += 1;
      else if (isFailedPhase(j.phase, j.decision, j.terminal)) failed += 1;
      else succeeded += 1;
    }
    return { running, succeeded, failed };
  }, [jobs]);

  const filtered = useMemo(() => {
    const sorted = [...jobs].sort((a, b) => (b.completed || b.started || 0) - (a.completed || a.started || 0));
    if (filter === 'all') return sorted;
    if (filter === 'running') return sorted.filter((j) => !j.terminal);
    return sorted.filter((j) => getJobMeta(j.type).group === filter);
  }, [jobs, filter]);

  const copyId = (id: string, e: React.MouseEvent) => {
    e.stopPropagation();
    if (!navigator.clipboard?.writeText) return;
    void navigator.clipboard
      .writeText(id)
      .then(() => {
        setCopiedId(id);
        setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 1600);
      })
      .catch(() => {});
  };

  const handleCancel = async (j: JobEntry, e: React.MouseEvent) => {
    e.stopPropagation();
    const k = `${j.type}:${j.id}`;
    setCancellingKey(k);
    try {
      await onCancelJob(j);
    } finally {
      setCancellingKey(null);
    }
  };

  const filterChips: Array<{ key: FilterKey; label: string }> = [
    { key: 'all', label: `All (${jobs.length})` },
    { key: 'running', label: `Running (${stats.running})` },
    { key: 'schema', label: 'Schema' },
    { key: 'backup_restore', label: 'Backups' },
    { key: 'topology', label: 'Shards' },
    { key: 'by_query', label: 'Bulk' },
  ];

  return (
    <div className="panel">
      <div className="panel-head" style={{ flexWrap: 'wrap', gap: 10 }}>
        <div className="row" style={{ flexWrap: 'wrap', gap: 6 }}>
          {filterChips.map((chip) => (
            <button
              key={chip.key}
              type="button"
              className={`filter-pill ${filter === chip.key ? 'active' : ''}`}
              onClick={() => setFilter(chip.key)}
            >
              {chip.label}
            </button>
          ))}
        </div>

        <div className="row" style={{ gap: 12 }}>
          <div className="metric-inline-strip">
            <span><strong style={{ color: 'var(--ok)' }}>{stats.succeeded}</strong> ok</span>
            {stats.failed > 0 && <span><strong style={{ color: 'var(--danger)' }}>{stats.failed}</strong> failed</span>}
          </div>
          <label htmlFor="ops-jobs-auto" className="row" style={{ gap: 5, fontSize: 12, color: 'var(--text-secondary)', cursor: 'pointer' }}>
            <input
              id="ops-jobs-auto"
              name="jobs_auto_refresh"
              type="checkbox"
              checked={autoRefresh}
              onChange={(e) => onToggleAutoRefresh(e.target.checked)}
            />
            Live
          </label>
          <button type="button" className="btn btn-sm" onClick={onRefresh} disabled={loading}>
            <RefreshCw size={12} /> Refresh
          </button>
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="empty-state"><strong>No background tasks</strong></div>
      ) : (
        <div className="table-wrap">
          <table className="data-table spacious-table">
            <thead>
              <tr>
                <th style={{ width: 28 }}></th>
                <th>Task</th>
                <th>Status</th>
                <th>Detail</th>
                <th>Log / Span</th>
                <th style={{ textAlign: 'right' }}>Action</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((j) => {
                const rowKey = `${j.type}:${j.id}`;
                const meta = getJobMeta(j.type);
                const isExpanded = expandedKey === rowKey;
                const isCancellable =
                  !j.terminal &&
                  ((j.type === 'by_query' && canCancelByQuery) ||
                    (j.type === 'layout' && canCancelLayout) ||
                    (j.type === 'schema' && canCancelSchema));
                return (
                  <React.Fragment key={rowKey}>
                    <tr
                      className="clickable"
                      style={isExpanded ? { background: 'var(--bg-subtle)' } : undefined}
                      onClick={() => setExpandedKey(isExpanded ? null : rowKey)}
                    >
                      <td className="muted">
                        {isExpanded ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                      </td>
                      <td>
                        <div className="row" style={{ gap: 8 }}>
                          <span className="badge badge-blue" style={{ gap: 4 }}>
                            {meta.icon} {meta.label}
                          </span>
                          <span className="mono muted" style={{ fontSize: 11.5 }}>{j.id.slice(0, 12)}</span>
                        </div>
                      </td>
                      <td>
                        <span className={`badge ${phaseBadgeClass(j.phase, j.terminal, j.decision)}`}>{j.phase}</span>
                      </td>
                      <td className="muted">{j.detail || j.decision || '—'}</td>
                      <td className="mono tabular nowrap muted">{formatJobSpan(j)}</td>
                      <td style={{ textAlign: 'right' }}>
                        {isCancellable ? (
                          <button
                            type="button"
                            className="btn btn-danger btn-sm"
                            disabled={cancellingKey === rowKey}
                            onClick={(e) => void handleCancel(j, e)}
                          >
                            {cancellingKey === rowKey ? '…' : 'Cancel'}
                          </button>
                        ) : (
                          <span className="muted" style={{ fontSize: 11.5 }}>{j.terminal ? 'Done' : 'Active'}</span>
                        )}
                      </td>
                    </tr>
                    {isExpanded && (
                      <tr>
                        <td colSpan={6} style={{ background: 'var(--bg-code)', padding: '12px 16px' }}>
                          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, minmax(0, 1fr))', gap: 12 }}>
                            <div>
                              <div className="kpi-label">Task ID</div>
                              <div className="row" style={{ gap: 6, marginTop: 2 }}>
                                <code style={{ fontSize: 11.5, wordBreak: 'break-all' }}>{j.id}</code>
                                <button
                                  type="button"
                                  className="btn btn-ghost btn-icon"
                                  onClick={(e) => copyId(j.id, e)}
                                  title="Copy Task ID"
                                  aria-label="Copy Task ID"
                                >
                                  {copiedId === j.id ? <Check size={12} /> : <Copy size={12} />}
                                </button>
                              </div>
                            </div>
                            <div>
                              <div className="kpi-label">Decision</div>
                              <div className="mono" style={{ fontSize: 12, marginTop: 2 }}>{j.decision || '—'}</div>
                            </div>
                            <div>
                              <div className="kpi-label">Started</div>
                              <div className="tabular mono" style={{ fontSize: 12, marginTop: 2 }}>{formatJobPoint(j.started)}</div>
                            </div>
                            <div>
                              <div className="kpi-label">Completed</div>
                              <div className="tabular mono" style={{ fontSize: 12, marginTop: 2 }}>
                                {j.terminal ? formatJobPoint(j.completed || j.started) : 'Running'}
                              </div>
                            </div>
                          </div>
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};
