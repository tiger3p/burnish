import React, { useMemo } from 'react';
import type { ClusterNodeStats, ClusterShardStats } from '../../api/types';

interface ShardMatrixProps {
  nodes: ClusterNodeStats[];
  shards: ClusterShardStats[];
  metaLeader: number;
  emptyMessage?: string;
  onOpenCollection?: (kind: string) => void;
  onOpenShards?: () => void;
}

const U64_MAX_F = 2 ** 64 - 1;

function rangeLabel(sh: ClusterShardStats): string {
  if (sh.range_first === undefined || sh.range_last === undefined) return '';
  const lo = Math.max(0, Math.min(100, Math.round((Number(sh.range_first) / U64_MAX_F) * 100)));
  const hi = Math.max(0, Math.min(100, Math.round((Number(sh.range_last) / U64_MAX_F) * 100)));
  return `[${lo}%–${hi}%]`;
}

export const ShardMatrix: React.FC<ShardMatrixProps> = ({
  nodes,
  shards,
  metaLeader,
  emptyMessage = 'No collections yet',
  onOpenCollection,
  onOpenShards,
}) => {
  const kinds = useMemo(() => {
    const map = new Map<string, { docs: number; shardCount: number }>();
    for (const s of shards) {
      const cur = map.get(s.kind) ?? { docs: 0, shardCount: 0 };
      cur.docs += s.live_docs;
      cur.shardCount += 1;
      map.set(s.kind, cur);
    }
    return Array.from(map.entries())
      .map(([kind, meta]) => ({ kind, ...meta }))
      .sort((a, b) => a.kind.localeCompare(b.kind));
  }, [shards]);

  const cellMap = useMemo(() => {
    const m = new Map<string, ClusterShardStats[]>();
    for (const s of shards) {
      const hosting = new Set<number>(s.voters);
      if (s.leader > 0) hosting.add(s.leader);
      for (const nid of hosting) {
        const key = `${nid}::${s.kind}`;
        const list = m.get(key) ?? [];
        list.push(s);
        m.set(key, list);
      }
    }
    for (const list of m.values()) {
      list.sort((a, b) => a.shard_id - b.shard_id);
    }
    return m;
  }, [shards]);

  if (nodes.length === 0 || kinds.length === 0) {
    return (
      <div className="empty-state">
        <strong>{emptyMessage}</strong>
      </div>
    );
  }

  return (
    <div>
      <div className="table-wrap">
        <table className="matrix-table">
          <thead>
            <tr>
              <th style={{ minWidth: 160 }}>Node</th>
              {kinds.map((col) => (
                <th key={col.kind} style={{ minWidth: 132 }}>
                  <div className="row" style={{ justifyContent: 'space-between', gap: 6 }}>
                    {onOpenCollection ? (
                      <button
                        type="button"
                        className="matrix-kind-btn"
                        onClick={() => onOpenCollection(col.kind)}
                      >
                        {col.kind}
                      </button>
                    ) : (
                      <span>{col.kind}</span>
                    )}
                    <span className="muted tabular" style={{ fontSize: 11, fontWeight: 400 }}>
                      {col.docs}
                    </span>
                  </div>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {nodes.map((n) => (
              <tr key={n.node_id}>
                <td>
                  <div className="row" style={{ gap: 6 }}>
                    <span className={`status-dot ${!n.alive ? 'red' : n.ready ? 'green' : 'yellow'}`} />
                    <strong>Node {n.node_id}</strong>
                    {n.node_id === metaLeader && <span className="badge badge-blue">Meta</span>}
                  </div>
                </td>
                {kinds.map((col) => {
                  const placed = cellMap.get(`${n.node_id}::${col.kind}`) ?? [];
                  return (
                    <td key={col.kind}>
                      {placed.length === 0 ? (
                        <span className="muted">—</span>
                      ) : (
                        <div className="matrix-cell-blocks">
                          {placed.map((sh) => {
                            const isLeader = sh.leader === n.node_id;
                            const stateClass = sh.fenced
                              ? 'fenced'
                              : sh.frozen
                                ? 'frozen'
                                : isLeader
                                  ? 'leader'
                                  : 'follower';
                            const tip = `#${sh.shard_id} ${sh.kind} ${rangeLabel(sh)} · ${
                              isLeader ? 'Leader' : 'Follower'
                            } · ${sh.live_docs} docs`;
                            return (
                              <button
                                key={sh.shard_id}
                                type="button"
                                className={`shard-block ${stateClass}`}
                                title={tip}
                                onClick={() => onOpenShards?.()}
                              >
                                <span className="mono">#{sh.shard_id}</span>
                                <span className="shard-role">{isLeader ? 'L' : 'F'}</span>
                              </button>
                            );
                          })}
                        </div>
                      )}
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="matrix-legend">
        <span className="row" style={{ gap: 5 }}>
          <span className="shard-block leader" style={{ pointerEvents: 'none', padding: '1px 5px' }}>L</span> Leader
        </span>
        <span className="row" style={{ gap: 5 }}>
          <span className="shard-block follower" style={{ pointerEvents: 'none', padding: '1px 5px' }}>F</span> Follower
        </span>
        <span className="row" style={{ gap: 5 }}>
          <span className="shard-block fenced" style={{ pointerEvents: 'none', padding: '1px 5px' }}>!</span> Fenced
        </span>
        <span className="row" style={{ gap: 5 }}>
          <span className="shard-block frozen" style={{ pointerEvents: 'none', padding: '1px 5px' }}>*</span> Frozen
        </span>
      </div>
    </div>
  );
};
