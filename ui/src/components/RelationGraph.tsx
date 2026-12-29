import React, { useEffect, useMemo, useRef, useState } from 'react';
import { ZoomIn, ZoomOut, RotateCcw, Plus, Pencil, Play, Table2, FileCode2 } from 'lucide-react';
import type { CollectionInfo } from '../api/types';

interface RelationGraphProps {
  collections: CollectionInfo[];
  selectedKind: string | null;
  canManage: boolean;
  onSelect: (kind: string) => void;
  onEditCollection: (col: CollectionInfo) => void;
  onCreateCollection: (prefillKind?: string) => void;
  onOpenDocuments?: (kind: string) => void;
  onOpenSchema?: (kind: string) => void;
  onRunJoin?: (sourceKind: string, refField: string, targetKind: string) => void;
  canReadKind?: (kind: string) => boolean;
}

interface CardLayout {
  x: number;
  y: number;
}

interface ErdNode {
  kind: string;
  collection: CollectionInfo | null;
  fields: Array<{ name: string; type: string }>;
  refs: Array<{ name: string; target_kind: string | null }>;
  height: number;
}

interface ErdEdge {
  id: string;
  from: string;
  to: string;
  field: string;
  refRowIndex: number;
  parallelIndex: number;
  parallelTotal: number;
  dangling: boolean;
}

const CARD_W = 244;
const HEADER_H = 36;
const ROW_H = 24;
const SECTION_H = 18;
const MAX_VISIBLE_FIELDS = 6;

function computeNodeHeight(fieldCount: number, refCount: number, isGhost: boolean): number {
  if (isGhost) return HEADER_H + 34;
  const visibleFields = Math.min(fieldCount, MAX_VISIBLE_FIELDS) + (fieldCount > MAX_VISIBLE_FIELDS ? 1 : 0);
  const refsSection = refCount > 0 ? SECTION_H + refCount * ROW_H : 0;
  return HEADER_H + Math.max(1, visibleFields) * ROW_H + refsSection + 10;
}

/**
 * Clean left-to-right layered layout grouped by connected components so
 * edges flow smoothly from left source cards to right target cards without crossing cards.
 */
function buildInitialLayouts(nodes: ErdNode[], edges: ErdEdge[]): Record<string, CardLayout> {
  const byKind = new Map(nodes.map((n) => [n.kind, n]));
  const outDeg = new Map<string, number>();
  const inDeg = new Map<string, number>();
  const adj = new Map<string, Set<string>>();

  for (const n of nodes) {
    outDeg.set(n.kind, 0);
    inDeg.set(n.kind, 0);
    adj.set(n.kind, new Set());
  }
  for (const e of edges) {
    if (e.from === e.to) continue;
    outDeg.set(e.from, (outDeg.get(e.from) ?? 0) + 1);
    inDeg.set(e.to, (inDeg.get(e.to) ?? 0) + 1);
    adj.get(e.from)?.add(e.to);
    adj.get(e.to)?.add(e.from);
  }

  // Partition into connected components
  const visited = new Set<string>();
  const components: string[][] = [];
  for (const n of nodes) {
    if (visited.has(n.kind)) continue;
    const comp: string[] = [];
    const queue = [n.kind];
    visited.add(n.kind);
    while (queue.length > 0) {
      const cur = queue.shift()!;
      comp.push(cur);
      for (const nxt of adj.get(cur) ?? []) {
        if (!visited.has(nxt)) {
          visited.add(nxt);
          queue.push(nxt);
        }
      }
    }
    components.push(comp);
  }

  // Connected components first, then isolated singletons
  components.sort((a, b) => b.length - a.length || a[0].localeCompare(b[0]));

  const out: Record<string, CardLayout> = {};
  const COL_X_LEFT = 56;
  const COL_X_RIGHT = 440;
  const GAP_Y = 36;
  const COMP_GAP_Y = 52;
  let cursorY = 44;

  const singletons: string[] = [];

  for (const comp of components) {
    if (comp.length === 1) {
      singletons.push(comp[0]);
      continue;
    }
    const sources = comp.filter((k) => (outDeg.get(k) ?? 0) > 0);
    const targets = comp.filter((k) => (outDeg.get(k) ?? 0) === 0);
    const leftList = sources.length > 0 ? sources : [comp[0]];
    const rightList = targets.length > 0 ? targets : comp.slice(1);

    let leftY = cursorY;
    for (const k of leftList) {
      out[k] = { x: COL_X_LEFT, y: leftY };
      leftY += (byKind.get(k)?.height ?? 140) + GAP_Y;
    }

    let rightY = cursorY;
    for (const k of rightList) {
      out[k] = { x: COL_X_RIGHT, y: rightY };
      rightY += (byKind.get(k)?.height ?? 140) + GAP_Y;
    }

    cursorY = Math.max(leftY, rightY) + (COMP_GAP_Y - GAP_Y);
  }

  if (singletons.length > 0) {
    let sx = COL_X_LEFT;
    let rowMaxH = 0;
    for (let i = 0; i < singletons.length; i++) {
      const k = singletons[i];
      const h = byKind.get(k)?.height ?? 140;
      if (i > 0 && i % 3 === 0) {
        sx = COL_X_LEFT;
        cursorY += rowMaxH + GAP_Y;
        rowMaxH = 0;
      }
      out[k] = { x: sx, y: cursorY };
      sx += CARD_W + 72;
      rowMaxH = Math.max(rowMaxH, h);
    }
  }

  return out;
}

export const RelationGraph: React.FC<RelationGraphProps> = ({
  collections,
  selectedKind,
  canManage,
  onSelect,
  onEditCollection,
  onCreateCollection,
  onOpenDocuments,
  onOpenSchema,
  onRunJoin,
  canReadKind,
}) => {
  const { nodes, edges } = useMemo(() => {
    const colMap = new Map<string, CollectionInfo>();
    for (const c of collections) colMap.set(c.kind, c);

    const nodeList: ErdNode[] = [];
    const ghostKinds = new Set<string>();

    for (const c of collections) {
      const fields = (c.schema.fields ?? []).map((f) => ({ name: f.name, type: f.type }));
      const refs = (c.schema.references ?? []).map((r) => ({ name: r.name, target_kind: r.target_kind }));
      for (const r of refs) {
        if (r.target_kind && !colMap.has(r.target_kind)) ghostKinds.add(r.target_kind);
      }
      nodeList.push({
        kind: c.kind,
        collection: c,
        fields,
        refs,
        height: computeNodeHeight(fields.length, refs.length, false),
      });
    }

    for (const gk of ghostKinds) {
      nodeList.push({
        kind: gk,
        collection: null,
        fields: [],
        refs: [],
        height: computeNodeHeight(0, 0, true),
      });
    }

    const edgeList: ErdEdge[] = [];
    const pairCount = new Map<string, number>();
    for (const c of collections) {
      for (const r of c.schema.references ?? []) {
        if (!r.target_kind) continue;
        const k = `${c.kind}->${r.target_kind}`;
        pairCount.set(k, (pairCount.get(k) ?? 0) + 1);
      }
    }
    const pairSeen = new Map<string, number>();

    for (const c of collections) {
      const refs = c.schema.references ?? [];
      refs.forEach((r, refIdx) => {
        if (!r.target_kind) return;
        const k = `${c.kind}->${r.target_kind}`;
        const idx = pairSeen.get(k) ?? 0;
        pairSeen.set(k, idx + 1);
        edgeList.push({
          id: `${c.kind}:${r.name}:${r.target_kind}:${refIdx}`,
          from: c.kind,
          to: r.target_kind,
          field: r.name,
          refRowIndex: refIdx,
          parallelIndex: idx,
          parallelTotal: pairCount.get(k) ?? 1,
          dangling: !colMap.has(r.target_kind),
        });
      });
    }

    return { nodes: nodeList, edges: edgeList };
  }, [collections]);

  const [layouts, setLayouts] = useState<Record<string, CardLayout>>({});
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [zoom, setZoom] = useState(1);
  const [hoveredKind, setHoveredKind] = useState<string | null>(null);
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);

  const svgRef = useRef<SVGSVGElement>(null);
  const dragRef = useRef<
    | { mode: 'card'; kind: string; startX: number; startY: number; origX: number; origY: number }
    | { mode: 'pan'; startX: number; startY: number; origPanX: number; origPanY: number }
    | null
  >(null);

  const nodeSignature = useMemo(() => nodes.map((n) => `${n.kind}:${n.height}`).join('|'), [nodes]);
  useEffect(() => {
    setLayouts((prev) => {
      const fresh = buildInitialLayouts(nodes, edges);
      const next: Record<string, CardLayout> = {};
      for (const n of nodes) next[n.kind] = prev[n.kind] ?? fresh[n.kind];
      return next;
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [nodeSignature]);

  const resetView = () => {
    setLayouts(buildInitialLayouts(nodes, edges));
    setPan({ x: 0, y: 0 });
    setZoom(1);
  };

  const onCanvasPointerDown = (e: React.PointerEvent<SVGSVGElement>) => {
    if (e.button !== 0) return;
    setSelectedEdgeId(null);
    dragRef.current = {
      mode: 'pan',
      startX: e.clientX,
      startY: e.clientY,
      origPanX: pan.x,
      origPanY: pan.y,
    };
    e.currentTarget.setPointerCapture(e.pointerId);
  };

  const onCardPointerDown = (kind: string, e: React.PointerEvent<SVGGElement>) => {
    e.stopPropagation();
    setSelectedEdgeId(null);
    onSelect(kind);
    const pos = layouts[kind] ?? { x: 40, y: 40 };
    dragRef.current = {
      mode: 'card',
      kind,
      startX: e.clientX,
      startY: e.clientY,
      origX: pos.x,
      origY: pos.y,
    };
    svgRef.current?.setPointerCapture(e.pointerId);
  };

  const onPointerMove = (e: React.PointerEvent<SVGSVGElement>) => {
    const drag = dragRef.current;
    if (!drag) return;
    const dx = e.clientX - drag.startX;
    const dy = e.clientY - drag.startY;
    if (drag.mode === 'pan') {
      setPan({ x: drag.origPanX + dx, y: drag.origPanY + dy });
    } else {
      setLayouts((prev) => ({
        ...prev,
        [drag.kind]: {
          x: Math.round(drag.origX + dx / zoom),
          y: Math.round(drag.origY + dy / zoom),
        },
      }));
    }
  };

  const onPointerUp = (e: React.PointerEvent<SVGSVGElement>) => {
    if (dragRef.current) {
      dragRef.current = null;
      try {
        e.currentTarget.releasePointerCapture(e.pointerId);
      } catch {
        // ignore
      }
    }
  };

  const getRefPortY = (node: ErdNode, refIdx: number): number => {
    const visibleFields = Math.min(node.fields.length, MAX_VISIBLE_FIELDS) + (node.fields.length > MAX_VISIBLE_FIELDS ? 1 : 0);
    return HEADER_H + Math.max(1, visibleFields) * ROW_H + SECTION_H + refIdx * ROW_H + ROW_H / 2;
  };

  const nodeMap = useMemo(() => {
    const m = new Map<string, ErdNode>();
    for (const n of nodes) m.set(n.kind, n);
    return m;
  }, [nodes]);

  const selectedNode = selectedKind ? nodeMap.get(selectedKind) ?? null : null;
  const selectedEdge = selectedEdgeId ? edges.find((e) => e.id === selectedEdgeId) ?? null : null;
  const activeFocusKind = hoveredKind ?? selectedKind;

  return (
    <div className="erd-shell">
      <div className="erd-toolbar">
        <button type="button" className="btn btn-ghost btn-icon" title="Zoom out" aria-label="Zoom out" onClick={() => setZoom((z) => Math.max(0.5, Number((z - 0.15).toFixed(2))))}>
          <ZoomOut size={14} />
        </button>
        <span className="mono muted tabular" style={{ fontSize: 11, minWidth: 38, textAlign: 'center' }}>
          {Math.round(zoom * 100)}%
        </span>
        <button type="button" className="btn btn-ghost btn-icon" title="Zoom in" aria-label="Zoom in" onClick={() => setZoom((z) => Math.min(1.8, Number((z + 0.15).toFixed(2))))}>
          <ZoomIn size={14} />
        </button>
        <button type="button" className="btn btn-ghost btn-icon" title="Reset layout" aria-label="Reset layout" onClick={resetView}>
          <RotateCcw size={13} />
        </button>
      </div>

      <div className="erd-legend">
        <span className="row" style={{ gap: 5 }}>
          <span style={{ display: 'inline-block', width: 14, height: 2, background: 'var(--erd-edge-active)' }} />
          Reference
        </span>
        <span className="row" style={{ gap: 5 }}>
          <span style={{ display: 'inline-block', width: 14, borderTop: '2px dashed var(--warn)' }} />
          Pending target
        </span>
      </div>

      {/* Floating Contextual Action Pill */}
      {selectedEdge &&
      !selectedEdge.dangling &&
      onRunJoin &&
      (!canReadKind || (canReadKind(selectedEdge.from) && canReadKind(selectedEdge.to))) ? (
        <div className="erd-float-card">
          <span className="mono" style={{ fontWeight: 600 }}>
            {selectedEdge.from}.{selectedEdge.field} → {selectedEdge.to}
          </span>
          <button
            type="button"
            className="btn btn-primary btn-sm"
            onClick={() => onRunJoin(selectedEdge.from, selectedEdge.field, selectedEdge.to)}
          >
            <Play size={11} /> Run Join
          </button>
        </div>
      ) : selectedNode && selectedNode.collection ? (
        <div className="erd-float-card">
          <strong className="mono">{selectedNode.kind}</strong>
          {onOpenDocuments && (!canReadKind || canReadKind(selectedNode.kind)) && (
            <button type="button" className="btn btn-sm" onClick={() => onOpenDocuments(selectedNode.kind)}>
              <Table2 size={12} /> Documents
            </button>
          )}
          {onOpenSchema && (
            <button type="button" className="btn btn-sm" onClick={() => onOpenSchema(selectedNode.kind)}>
              <FileCode2 size={12} /> Schema
            </button>
          )}
          {canManage && (
            <button type="button" className="btn btn-sm" onClick={() => onEditCollection(selectedNode.collection!)}>
              <Pencil size={12} /> Edit
            </button>
          )}
        </div>
      ) : null}

      {nodes.length === 0 ? (
        <div className="empty-state" style={{ paddingTop: 180 }}>
          <strong>No collections yet</strong>
          {canManage && (
            <button type="button" className="btn btn-primary btn-sm" style={{ marginTop: 10 }} onClick={() => onCreateCollection()}>
              <Plus size={13} /> New Collection
            </button>
          )}
        </div>
      ) : (
        <svg
          ref={svgRef}
          width="100%"
          height="100%"
          style={{ cursor: 'grab' }}
          onPointerDown={onCanvasPointerDown}
          onPointerMove={onPointerMove}
          onPointerUp={onPointerUp}
          onPointerCancel={onPointerUp}
        >
          <defs>
            <marker id="erd-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
              <path d="M 0 1.5 L 10 5 L 0 8.5 z" fill="var(--erd-edge)" />
            </marker>
            <marker id="erd-arrow-active" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
              <path d="M 0 1.5 L 10 5 L 0 8.5 z" fill="var(--erd-edge-active)" />
            </marker>
            <marker id="erd-arrow-warn" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
              <path d="M 0 1.5 L 10 5 L 0 8.5 z" fill="var(--warn)" />
            </marker>
          </defs>

          <g transform={`translate(${pan.x}, ${pan.y}) scale(${zoom})`}>
            {/* 1. Entity Cards */}
            {nodes.map((node) => {
              const pos = layouts[node.kind] ?? { x: 40, y: 40 };
              const isGhost = node.collection === null;
              const isSelected = node.kind === selectedKind;
              const isRelated =
                !activeFocusKind ||
                activeFocusKind === node.kind ||
                edges.some((e) => (e.from === activeFocusKind && e.to === node.kind) || (e.to === activeFocusKind && e.from === node.kind));

              const visibleFields = node.fields.slice(0, MAX_VISIBLE_FIELDS);
              const extraFieldCount = Math.max(0, node.fields.length - MAX_VISIBLE_FIELDS);
              const fieldsBlockEndY = HEADER_H + Math.max(1, visibleFields.length + (extraFieldCount > 0 ? 1 : 0)) * ROW_H;

              return (
                <g
                  key={node.kind}
                  transform={`translate(${pos.x}, ${pos.y})`}
                  style={{
                    cursor: 'grab',
                    opacity: isRelated ? 1 : 0.35,
                    transition: 'opacity 140ms ease',
                  }}
                  onPointerDown={(e) => onCardPointerDown(node.kind, e)}
                  onMouseEnter={() => setHoveredKind(node.kind)}
                  onMouseLeave={() => setHoveredKind(null)}
                >
                  <rect
                    width={CARD_W}
                    height={node.height}
                    rx={8}
                    fill="var(--bg-surface)"
                    stroke={isSelected ? 'var(--accent)' : isGhost ? 'var(--warn)' : 'var(--border-strong)'}
                    strokeWidth={isSelected ? 1.8 : 1}
                    strokeDasharray={isGhost ? '5 4' : undefined}
                  />

                  <path
                    d={`M 0 8 Q 0 0 8 0 L ${CARD_W - 8} 0 Q ${CARD_W} 0 ${CARD_W} 8 L ${CARD_W} ${HEADER_H} L 0 ${HEADER_H} Z`}
                    fill={isSelected ? 'var(--accent-soft)' : isGhost ? 'var(--warn-bg)' : 'var(--bg-subtle)'}
                  />
                  <line x1={0} y1={HEADER_H} x2={CARD_W} y2={HEADER_H} stroke="var(--border)" strokeWidth={1} />

                  <text x={12} y={22} fill="var(--text-primary)" fontSize={12.5} fontWeight={600} fontFamily="var(--font-sans)">
                    {node.kind}
                  </text>
                  {node.collection ? (
                    <text x={CARD_W - 12} y={22} textAnchor="end" fill="var(--text-muted)" fontSize={10.5} fontFamily="var(--font-mono)">
                      {node.collection.total_docs}d
                    </text>
                  ) : (
                    <text x={CARD_W - 12} y={22} textAnchor="end" fill="var(--warn)" fontSize={10} fontWeight={600} fontFamily="var(--font-sans)">
                      pending
                    </text>
                  )}

                  {isGhost ? (
                    <g>
                      <text x={12} y={HEADER_H + 21} fill="var(--text-muted)" fontSize={11} fontFamily="var(--font-sans)">
                        Target not created
                      </text>
                      {canManage && (
                        <g
                          style={{ cursor: 'pointer' }}
                          onPointerDown={(e) => e.stopPropagation()}
                          onClick={(e) => {
                            e.stopPropagation();
                            onCreateCollection(node.kind);
                          }}
                        >
                          <rect x={CARD_W - 68} y={HEADER_H + 7} width={56} height={20} rx={4} fill="var(--accent)" />
                          <text x={CARD_W - 40} y={HEADER_H + 20} textAnchor="middle" fill="#ffffff" fontSize={10.5} fontWeight={600} fontFamily="var(--font-sans)">
                            + Create
                          </text>
                        </g>
                      )}
                    </g>
                  ) : (
                    <>
                      {visibleFields.length === 0 ? (
                        <text x={12} y={HEADER_H + 17} fill="var(--text-muted)" fontSize={11} fontStyle="italic">
                          No fields
                        </text>
                      ) : (
                        visibleFields.map((f, idx) => {
                          const y = HEADER_H + idx * ROW_H + 16;
                          return (
                            <g key={f.name}>
                              <text x={12} y={y} fill="var(--text-primary)" fontSize={11.5} fontFamily="var(--font-mono)">
                                {f.name}
                              </text>
                              <text x={CARD_W - 12} y={y} textAnchor="end" fill="var(--text-muted)" fontSize={10.5} fontFamily="var(--font-mono)">
                                {f.type}
                              </text>
                            </g>
                          );
                        })
                      )}

                      {extraFieldCount > 0 && (
                        <text x={12} y={HEADER_H + visibleFields.length * ROW_H + 15} fill="var(--text-muted)" fontSize={10.5}>
                          +{extraFieldCount} more
                        </text>
                      )}

                      {node.refs.length > 0 && (
                        <>
                          <line x1={0} y1={fieldsBlockEndY + 2} x2={CARD_W} y2={fieldsBlockEndY + 2} stroke="var(--border)" strokeWidth={1} />
                          <text x={12} y={fieldsBlockEndY + 14} fill="var(--text-muted)" fontSize={9.5} fontWeight={600} letterSpacing="0.06em">
                            REFERENCES
                          </text>
                          {node.refs.map((r, rIdx) => {
                            const rowY = fieldsBlockEndY + SECTION_H + rIdx * ROW_H;
                            return (
                              <g key={`${r.name}-${rIdx}`}>
                                <rect x={4} y={rowY + 2} width={CARD_W - 8} height={ROW_H - 4} rx={4} fill="var(--accent-soft)" />
                                <text x={12} y={rowY + 16} fill="var(--accent)" fontSize={11} fontWeight={600} fontFamily="var(--font-mono)">
                                  {r.name}
                                </text>
                                <text x={CARD_W - 14} y={rowY + 16} textAnchor="end" fill="var(--text-secondary)" fontSize={10.5} fontFamily="var(--font-mono)">
                                  → {r.target_kind ?? '*'}
                                </text>
                                <circle cx={CARD_W} cy={rowY + ROW_H / 2} r={3.5} fill="var(--accent)" />
                              </g>
                            );
                          })}
                        </>
                      )}
                    </>
                  )}
                  <circle cx={0} cy={HEADER_H / 2} r={3} fill="var(--bg-surface)" stroke="var(--border-strong)" strokeWidth={1.2} />
                </g>
              );
            })}

            {/* 2. Reference Arrows (rendered ABOVE cards) */}
            {edges.map((edge) => {
              const fromNode = nodeMap.get(edge.from);
              const toNode = nodeMap.get(edge.to);
              const fromPos = layouts[edge.from];
              const toPos = layouts[edge.to];
              if (!fromNode || !toNode || !fromPos || !toPos) return null;

              const isSelf = edge.from === edge.to;
              const isHighlighted =
                selectedEdgeId === edge.id ||
                edge.from === activeFocusKind ||
                edge.to === activeFocusKind;
              const strokeColor = edge.dangling ? 'var(--warn)' : isHighlighted ? 'var(--erd-edge-active)' : 'var(--erd-edge)';
              const markerId = edge.dangling ? 'url(#erd-arrow-warn)' : isHighlighted ? 'url(#erd-arrow-active)' : 'url(#erd-arrow)';

              const startY = fromPos.y + getRefPortY(fromNode, edge.refRowIndex);
              let pathD: string;
              let lx: number;
              let ly: number;

              if (isSelf) {
                const sx = fromPos.x + CARD_W;
                const ey = fromPos.y + HEADER_H / 2;
                const loopOut = 54 + edge.parallelIndex * 22;
                pathD = `M ${sx} ${startY} C ${sx + loopOut} ${startY}, ${sx + loopOut} ${ey}, ${sx + 2} ${ey}`;
                lx = sx + loopOut * 0.78;
                ly = (startY + ey) / 2;
              } else {
                const toCenterX = toPos.x + CARD_W / 2;
                const fromCenterX = fromPos.x + CARD_W / 2;
                const goRight = toCenterX >= fromCenterX;
                const sx = goRight ? fromPos.x + CARD_W : fromPos.x;
                const ex = goRight ? toPos.x - 2 : toPos.x + CARD_W + 2;
                const ey = toPos.y + HEADER_H / 2;

                const fanOffset = (edge.parallelIndex - (edge.parallelTotal - 1) / 2) * 28;
                const dx = Math.abs(ex - sx);
                const curve = Math.max(54, Math.min(160, dx * 0.45));
                const c1x = goRight ? sx + curve : sx - curve;
                const c2x = goRight ? ex - curve : ex + curve;
                const c1y = startY + fanOffset;
                const c2y = ey + fanOffset;
                pathD = `M ${sx} ${startY} C ${c1x} ${c1y}, ${c2x} ${c2y}, ${ex} ${ey}`;
                lx = (sx + 3 * c1x + 3 * c2x + ex) / 8;
                ly = (startY + 3 * c1y + 3 * c2y + ey) / 8;
              }

              const labelW = Math.max(48, edge.field.length * 6.8 + 16);

              return (
                <g
                  key={edge.id}
                  style={{
                    opacity: activeFocusKind && !isHighlighted ? 0.2 : 1,
                    transition: 'opacity 140ms ease',
                    cursor: 'pointer',
                  }}
                  onPointerDown={(e) => e.stopPropagation()}
                  onClick={(e) => {
                    e.stopPropagation();
                    setSelectedEdgeId(edge.id);
                    onSelect(edge.from);
                  }}
                >
                  <path d={pathD} fill="none" stroke="transparent" strokeWidth={12} />
                  <path
                    d={pathD}
                    fill="none"
                    stroke={strokeColor}
                    strokeWidth={isHighlighted ? 2.1 : 1.5}
                    strokeDasharray={edge.dangling ? '5 4' : undefined}
                    markerEnd={markerId}
                  />
                  <g transform={`translate(${lx - labelW / 2}, ${ly - 10})`}>
                    <rect width={labelW} height={20} rx={10} fill="var(--bg-surface)" stroke={strokeColor} strokeWidth={1} />
                    <text x={labelW / 2} y={13.5} textAnchor="middle" fill={strokeColor} fontSize={10.5} fontWeight={600} fontFamily="var(--font-mono)">
                      {edge.field}
                    </text>
                  </g>
                </g>
              );
            })}
          </g>
        </svg>
      )}
    </div>
  );
};
