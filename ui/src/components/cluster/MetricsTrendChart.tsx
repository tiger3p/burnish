import React, { useMemo, useState } from 'react';
import { Trash2 } from 'lucide-react';
import type { ClusterOverview } from '../../api/types';

export interface MetricsSample {
  ts: number;
  p50: number;
  p95: number;
  heapMiB: number;
  docs: number;
}

const STORAGE_KEY = 'burnish_cluster_metrics_ring_v1';
const WINDOW_MS = 30 * 60 * 1000; // 30 minutes
const MAX_SAMPLES = 120;
const MIN_GAP_MS = 3500;

export function loadMetricsRing(): MetricsSample[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as unknown;
    if (!Array.isArray(parsed)) return [];
    const cutoff = Date.now() - WINDOW_MS;
    return parsed
      .filter((s): s is MetricsSample => {
        if (!s || typeof s !== 'object') return false;
        const m = s as Partial<MetricsSample>;
        return (
          typeof m.ts === 'number' &&
          Number.isFinite(m.ts) &&
          m.ts >= cutoff &&
          typeof m.p50 === 'number' &&
          Number.isFinite(m.p50) &&
          typeof m.p95 === 'number' &&
          Number.isFinite(m.p95) &&
          typeof m.heapMiB === 'number' &&
          Number.isFinite(m.heapMiB) &&
          typeof m.docs === 'number' &&
          Number.isFinite(m.docs)
        );
      })
      .slice(-MAX_SAMPLES);
  } catch {
    return [];
  }
}

export function appendMetricsSample(ov: ClusterOverview): MetricsSample[] {
  const now = Date.now();
  const prev = loadMetricsRing();
  const alive = ov.nodes.filter((n) => n.alive);
  if (alive.length === 0) return prev;

  const p50 = alive.reduce((sum, n) => sum + n.latency.search.p50_ms, 0) / alive.length;
  const p95 = Math.max(...alive.map((n) => n.latency.search.p95_ms));
  const heapBytes = alive.reduce(
    (sum, n) => sum + n.memory.data_used + n.memory.control_used + n.memory.native_used,
    0,
  );
  const totalDocs = ov.shards.reduce((sum, s) => sum + s.live_docs, 0);
  const sample: MetricsSample = {
    ts: now,
    p50: Number(p50.toFixed(2)),
    p95: Number(p95.toFixed(2)),
    heapMiB: Number((heapBytes / (1024 * 1024)).toFixed(1)),
    docs: totalDocs,
  };

  if (prev.length > 0 && now - prev[prev.length - 1].ts < MIN_GAP_MS) {
    return prev;
  }

  const cutoff = now - WINDOW_MS;
  const next = [...prev.filter((s) => s.ts >= cutoff), sample].slice(-MAX_SAMPLES);
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
  } catch {
    // ignore storage quota errors
  }
  return next;
}

export function clearMetricsRing(): void {
  try {
    localStorage.removeItem(STORAGE_KEY);
  } catch {
    // ignore
  }
}

interface MiniSeriesProps {
  title: string;
  unit: string;
  samples: MetricsSample[];
  series: Array<{ label: string; color: string; get: (s: MetricsSample) => number }>;
  hoverIdx: number | null;
  onHover: (idx: number | null) => void;
}

const CHART_W = 540;
const CHART_H = 86;
const PAD_X = 4;
const PAD_Y = 8;

function formatClock(ts: number): string {
  const d = new Date(ts);
  return d.toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

const MiniSeriesChart: React.FC<MiniSeriesProps> = ({ title, unit, samples, series, hoverIdx, onHover }) => {
  const { maxVal, paths, activeIdx } = useMemo(() => {
    const vals: number[] = [];
    for (const s of samples) {
      for (const ser of series) vals.push(ser.get(s));
    }
    const rawMax = Math.max(0.01, ...vals);
    const ceiling = rawMax * 1.15;
    const innerW = CHART_W - PAD_X * 2;
    const innerH = CHART_H - PAD_Y * 2;

    const computed = series.map((ser) => {
      const pts = samples.map((s, i) => {
        const x = PAD_X + (samples.length === 1 ? innerW / 2 : (i / (samples.length - 1)) * innerW);
        const y = PAD_Y + innerH - (ser.get(s) / ceiling) * innerH;
        return { x, y };
      });
      const line = pts.map((p, i) => `${i === 0 ? 'M' : 'L'}${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(' ');
      const area =
        pts.length >= 2
          ? `${line} L${pts[pts.length - 1].x.toFixed(1)},${(CHART_H - PAD_Y).toFixed(1)} L${pts[0].x.toFixed(1)},${(CHART_H - PAD_Y).toFixed(1)} Z`
          : '';
      return { ser, pts, line, area };
    });
    return {
      maxVal: ceiling,
      paths: computed,
      activeIdx: hoverIdx !== null && hoverIdx < samples.length ? hoverIdx : samples.length - 1,
    };
  }, [samples, series, hoverIdx]);

  const activeSample = samples[activeIdx];
  const activeX =
    PAD_X + (samples.length === 1 ? (CHART_W - PAD_X * 2) / 2 : (activeIdx / (samples.length - 1)) * (CHART_W - PAD_X * 2));

  return (
    <div className="trend-card">
      <div className="trend-card-head">
        <span className="kpi-label">{title}</span>
        <div className="row" style={{ gap: 10, fontSize: 11.5 }}>
          {series.map((ser) => (
            <span key={ser.label} className="row tabular" style={{ gap: 4 }}>
              <span className="legend-dot" style={{ background: ser.color }} />
              <span className="muted">{ser.label}</span>
              <strong className="mono">{ser.get(activeSample).toFixed(unit === 'ms' ? 2 : 1)} {unit}</strong>
            </span>
          ))}
        </div>
      </div>

      <svg
        viewBox={`0 0 ${CHART_W} ${CHART_H}`}
        className="trend-svg"
        role="img"
        aria-label={`${title} live trend`}
        onMouseLeave={() => onHover(null)}
        onMouseMove={(e) => {
          const rect = e.currentTarget.getBoundingClientRect();
          if (rect.width <= 0 || samples.length < 2) return;
          const rel = Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width));
          onHover(Math.round(rel * (samples.length - 1)));
        }}
      >
        <line x1={PAD_X} y1={PAD_Y} x2={CHART_W - PAD_X} y2={PAD_Y} stroke="var(--border)" strokeDasharray="2 3" />
        <line x1={PAD_X} y1={CHART_H / 2} x2={CHART_W - PAD_X} y2={CHART_H / 2} stroke="var(--border)" strokeDasharray="2 3" />
        <line x1={PAD_X} y1={CHART_H - PAD_Y} x2={CHART_W - PAD_X} y2={CHART_H - PAD_Y} stroke="var(--border)" />

        {paths.map(({ ser, line, area }) => (
          <g key={ser.label}>
            {area && <path d={area} fill={ser.color} fillOpacity={0.08} />}
            <path d={line} fill="none" stroke={ser.color} strokeWidth={1.75} strokeLinejoin="round" strokeLinecap="round" />
          </g>
        ))}

        {hoverIdx !== null && (
          <line x1={activeX} y1={PAD_Y} x2={activeX} y2={CHART_H - PAD_Y} stroke="var(--border-strong)" strokeDasharray="2 2" />
        )}
        {paths.map(({ ser, pts }) => {
          const pt = pts[activeIdx];
          if (!pt) return null;
          return <circle key={ser.label} cx={pt.x} cy={pt.y} r={3} fill={ser.color} stroke="var(--bg-surface)" strokeWidth={1.5} />;
        })}
      </svg>

      <div className="trend-axis muted mono tabular">
        <span>{formatClock(samples[0].ts)}</span>
        <span>{hoverIdx !== null ? formatClock(activeSample.ts) : `peak ${maxVal.toFixed(unit === 'ms' ? 1 : 0)} ${unit}`}</span>
        <span>{formatClock(samples[samples.length - 1].ts)}</span>
      </div>
    </div>
  );
};

interface MetricsTrendChartProps {
  samples: MetricsSample[];
  onClear: () => void;
}

export const MetricsTrendChart: React.FC<MetricsTrendChartProps> = ({ samples, onClear }) => {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  // Never render fake flat lines on first load — only appear once >= 2 real samples exist
  if (samples.length < 2) return null;

  const spanSec = Math.max(1, Math.round((samples[samples.length - 1].ts - samples[0].ts) / 1000));
  const spanLabel = spanSec < 60 ? `${spanSec}s` : `${Math.round(spanSec / 60)}m`;

  return (
    <div className="panel" style={{ marginBottom: 16 }}>
      <div className="panel-head">
        <div className="row" style={{ gap: 8 }}>
          <h2>Session Trend</h2>
          <span className="muted tabular" style={{ fontSize: 11.5 }}>
            {samples.length} samples · {spanLabel}
          </span>
        </div>
        <button type="button" className="btn btn-ghost btn-sm" onClick={onClear} title="Clear session history">
          <Trash2 size={12} /> Clear
        </button>
      </div>
      <div className="trend-grid">
        <MiniSeriesChart
          title="Search Latency"
          unit="ms"
          samples={samples}
          series={[
            { label: 'p50', color: 'var(--accent)', get: (s) => s.p50 },
            { label: 'p95', color: 'var(--warn)', get: (s) => s.p95 },
          ]}
          hoverIdx={hoverIdx}
          onHover={setHoverIdx}
        />
        <MiniSeriesChart
          title="Cluster Heap"
          unit="MiB"
          samples={samples}
          series={[{ label: 'used', color: 'var(--pool-ctrl)', get: (s) => s.heapMiB }]}
          hoverIdx={hoverIdx}
          onHover={setHoverIdx}
        />
      </div>
    </div>
  );
};
