import React, { useMemo, useState } from 'react';
import {
  RefreshCw,
  Split,
  Merge,
  Scale,
  ArrowRightLeft,
  Users,
  Code2,
  Check,
  AlertTriangle,
  CheckCircle2,
  Play,
  ChevronDown,
  ChevronRight,
  Search,
} from 'lucide-react';
import { ApiError, apiRequest } from '../../api/client';
import type { ClusterNodeStats, ClusterOverview, ClusterShardStats } from '../../api/types';
import { Drawer } from '../Drawer';

interface TopologyTabProps {
  cluster: ClusterOverview | null;
  loadingCluster: boolean;
  onRefreshCluster: () => void;
  onSuccess: (msg: string) => void;
  onError: (msg: string) => void;
  onJobsChanged: () => void;
}

const U64_MAX = 18446744073709551615n;

function toClampedU64(v: number | bigint | undefined, fallback: bigint): bigint {
  if (v === undefined) return fallback;
  if (typeof v === 'bigint') {
    if (v < 0n) return fallback;
    return v > U64_MAX ? U64_MAX : v;
  }
  if (!Number.isFinite(v) || v < 0) return fallback;
  if (v >= 2 ** 64) return U64_MAX;
  return BigInt(Math.trunc(v));
}

function keyspacePct(v: bigint): number {
  return Number((v * 1000n) / U64_MAX) / 10;
}

function formatRangePct(sh: ClusterShardStats): string {
  const lo = toClampedU64(sh.range_first, 0n);
  const hi = toClampedU64(sh.range_last, U64_MAX);
  return `${keyspacePct(lo).toFixed(0)}%–${keyspacePct(hi).toFixed(0)}%`;
}

function computeSplitMidpoint(sh: ClusterShardStats | undefined): string {
  if (!sh) return '9223372036854775807';
  const lo = toClampedU64(sh.range_first, 0n);
  const hi = toClampedU64(sh.range_last, U64_MAX);
  if (hi <= lo) return lo.toString();
  return (lo + (hi - lo) / 2n).toString();
}

function parseStrictPositiveU64(raw: string, label: string): bigint {
  const t = raw.trim();
  if (!/^\d+$/.test(t)) throw new Error(`${label} must be a positive decimal integer.`);
  const v = BigInt(t);
  if (v < 1n || v > U64_MAX) throw new Error(`${label} out of u64 range.`);
  return v;
}

function parseStrictPort(raw: string): number {
  const t = raw.trim();
  if (!/^\d+$/.test(t)) throw new Error('Port must be 1..65535.');
  const p = Number(t);
  if (!Number.isSafeInteger(p) || p < 1 || p > 65535) throw new Error('Port must be 1..65535.');
  return p;
}

function parseNodeIdCsv(csv: string): bigint[] {
  const set = new Set<bigint>();
  for (const part of csv.split(',')) {
    const t = part.trim();
    if (!t) continue;
    set.add(parseStrictPositiveU64(t, `Node ID "${t}"`));
  }
  return Array.from(set).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

function mergeNodeLists(base: number[], extraCsv: string): bigint[] {
  const set = new Set<bigint>(base.map((n) => BigInt(n)));
  for (const b of parseNodeIdCsv(extraCsv)) set.add(b);
  return Array.from(set).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

function formatBigArray(arr: bigint[]): string {
  return `[${arr.map((n) => n.toString()).join(', ')}]`;
}

function toggleNode(list: number[], id: number): number[] {
  return list.includes(id) ? list.filter((x) => x !== id) : [...list, id].sort((a, b) => a - b);
}

function parseHostPort(endpoint: string | undefined): { host: string; port: string } | null {
  if (!endpoint || endpoint === 'local') return null;
  const t = endpoint.trim();
  if (t.startsWith('[')) {
    const idx = t.indexOf(']:');
    return idx > 1 ? { host: t.slice(1, idx), port: t.slice(idx + 2) } : null;
  }
  const c = t.lastIndexOf(':');
  if (c <= 0 || c === t.length - 1) return null;
  const p = t.slice(c + 1);
  return /^\d+$/.test(p) ? { host: t.slice(0, c), port: p } : null;
}

type DrawerKind = null | 'split' | 'merge' | 'rebalance' | 'owner' | 'quorum' | 'raw';

interface MergePair {
  key: string;
  kind: string;
  left: ClusterShardStats;
  right: ClusterShardStats;
}

export const TopologyTab: React.FC<TopologyTabProps> = ({
  cluster,
  loadingCluster,
  onRefreshCluster,
  onSuccess,
  onError,
  onJobsChanged,
}) => {
  const nodes: ClusterNodeStats[] = cluster?.nodes ?? [];
  const shards: ClusterShardStats[] = cluster?.shards ?? [];
  const maxShardId = useMemo(() => shards.reduce((m, s) => Math.max(m, s.shard_id), 100), [shards]);

  const [drawer, setDrawer] = useState<DrawerKind>(null);
  const [submitting, setSubmitting] = useState(false);
  const [drawerErr, setDrawerErr] = useState<string | null>(null);
  const [kindFilter, setKindFilter] = useState('');
  const [unhealthyOnly, setUnhealthyOnly] = useState(false);
  const [collapsedKinds, setCollapsedKinds] = useState<Record<string, boolean>>({});

  // Split form
  const [splitShard, setSplitShard] = useState<ClusterShardStats | null>(null);
  const [splitSource, setSplitSource] = useState('');
  const [splitKey, setSplitKey] = useState('9223372036854775807');
  const [splitLeftId, setSplitLeftId] = useState('');
  const [splitRightId, setSplitRightId] = useState('');
  const [splitLeftNodes, setSplitLeftNodes] = useState<number[]>([1]);
  const [splitRightNodes, setSplitRightNodes] = useState<number[]>([1]);

  // Merge form
  const [mergePairKey, setMergePairKey] = useState('');
  const [mergeManualLeft, setMergeManualLeft] = useState('101');
  const [mergeManualRight, setMergeManualRight] = useState('102');
  const [mergeTargetId, setMergeTargetId] = useState('');
  const [mergeTargetNodes, setMergeTargetNodes] = useState<number[]>([1]);

  // Rebalance form
  const [rebScope, setRebScope] = useState('');
  const [rebNodes, setRebNodes] = useState<number[]>([1]);
  const [rebExtra, setRebExtra] = useState('');

  // Owner transfer form
  const [ownerScope, setOwnerScope] = useState('');
  const [ownerTargetNode, setOwnerTargetNode] = useState('');
  const [ownerHost, setOwnerHost] = useState('127.0.0.1');
  const [ownerPort, setOwnerPort] = useState('19000');

  // Quorum form
  const [memVoters, setMemVoters] = useState<number[]>([1]);
  const [memExtra, setMemExtra] = useState('');
  const [memLearners, setMemLearners] = useState('');

  // Raw API drawer
  const [rawEndpoint, setRawEndpoint] = useState<'layout' | 'owner' | 'membership'>('layout');
  const [rawBody, setRawBody] = useState('{\n  "rebalance": [{ "scope": 101, "nodes": [1] }]\n}');

  const groupedByKind = useMemo(() => {
    const map = new Map<string, ClusterShardStats[]>();
    for (const s of shards) {
      const arr = map.get(s.kind) ?? [];
      arr.push(s);
      map.set(s.kind, arr);
    }
    return Array.from(map.entries())
      .map(([kind, list]) => ({
        kind,
        shards: [...list].sort((a, b) => {
          const af = toClampedU64(a.range_first, 0n);
          const bf = toClampedU64(b.range_first, 0n);
          if (af !== bf) return af < bf ? -1 : 1;
          return a.shard_id - b.shard_id;
        }),
        totalDocs: list.reduce((acc, x) => acc + x.live_docs, 0),
      }))
      .sort((a, b) => a.kind.localeCompare(b.kind));
  }, [shards]);

  const mergePairs = useMemo<MergePair[]>(() => {
    const out: MergePair[] = [];
    for (const grp of groupedByKind) {
      for (let i = 0; i < grp.shards.length - 1; i++) {
        out.push({
          key: `${grp.shards[i].shard_id}:${grp.shards[i + 1].shard_id}`,
          kind: grp.kind,
          left: grp.shards[i],
          right: grp.shards[i + 1],
        });
      }
    }
    return out;
  }, [groupedByKind]);

  const openSplit = (sh: ClusterShardStats) => {
    setDrawerErr(null);
    setSplitShard(sh);
    setSplitSource(String(sh.shard_id));
    setSplitKey(computeSplitMidpoint(sh));
    setSplitLeftId(String(maxShardId + 1));
    setSplitRightId(String(maxShardId + 2));
    const base = sh.voters.length > 0 ? [...sh.voters] : [sh.leader || 1];
    setSplitLeftNodes(base);
    setSplitRightNodes(base);
    setDrawer('split');
  };

  const openTransfer = (sh: ClusterShardStats) => {
    setDrawerErr(null);
    setOwnerScope(String(sh.shard_id));
    const cand = nodes.find((n) => n.node_id !== sh.leader) ?? nodes[0];
    setOwnerTargetNode(String(cand?.node_id ?? 2));
    const parsed = parseHostPort(cand?.endpoint);
    setOwnerHost(parsed?.host ?? '127.0.0.1');
    setOwnerPort(parsed?.port ?? '19000');
    setDrawer('owner');
  };

  const openRebalance = (sh: ClusterShardStats) => {
    setDrawerErr(null);
    setRebScope(String(sh.shard_id));
    setRebNodes(sh.voters.length > 0 ? [...sh.voters] : [sh.leader || 1]);
    setRebExtra('');
    setDrawer('rebalance');
  };

  const openMerge = () => {
    setDrawerErr(null);
    if (mergePairs.length > 0) {
      setMergePairKey(mergePairs[0].key);
      setMergeTargetNodes(mergePairs[0].left.voters.length > 0 ? [...mergePairs[0].left.voters] : [1]);
    }
    setMergeTargetId(String(maxShardId + 1));
    setDrawer('merge');
  };

  const openQuorum = () => {
    setDrawerErr(null);
    const ids = nodes.map((n) => n.node_id).sort((a, b) => a - b);
    setMemVoters(ids.length > 0 ? ids : [1]);
    setMemExtra('');
    setMemLearners('');
    setDrawer('quorum');
  };

  const executeDrawer = async () => {
    if (!drawer) return;
    setDrawerErr(null);
    let endpoint = '/v1/admin/layout';
    let rawJson = '';
    let label = '';

    try {
      if (drawer === 'split') {
        const source = parseStrictPositiveU64(splitSource, 'Source shard');
        const leftScope = parseStrictPositiveU64(splitLeftId, 'Left shard');
        const rightScope = parseStrictPositiveU64(splitRightId, 'Right shard');
        if (leftScope === rightScope || leftScope === source || rightScope === source) {
          throw new Error('Source, left, and right shard IDs must be distinct.');
        }
        const keyStr = splitKey.trim();
        if (!/^\d+$/.test(keyStr)) throw new Error('Split key must be a decimal integer.');
        const keyBig = BigInt(keyStr);
        if (keyBig >= U64_MAX) throw new Error('Split key must be less than u64 max.');
        if (splitShard && BigInt(splitShard.shard_id) === source) {
          const lo = toClampedU64(splitShard.range_first, 0n);
          const hi = toClampedU64(splitShard.range_last, U64_MAX);
          if (keyBig < lo || keyBig >= hi) throw new Error('Split key outside shard keyspace range.');
        }
        if (splitLeftNodes.length === 0 || splitRightNodes.length === 0) throw new Error('Select at least one voter node.');
        rawJson = `{"split":{"source_scope":${source},"split_key":${keyBig},"left_scope":${leftScope},"left_nodes":${formatBigArray(splitLeftNodes.map(BigInt))},"right_scope":${rightScope},"right_nodes":${formatBigArray(splitRightNodes.map(BigInt))}}}`;
        label = `Split #${source} → #${leftScope} + #${rightScope}`;
      } else if (drawer === 'merge') {
        let leftScope: bigint;
        let rightScope: bigint;
        if (mergePairs.length > 0) {
          const pair = mergePairs.find((p) => p.key === mergePairKey) ?? mergePairs[0];
          leftScope = BigInt(pair.left.shard_id);
          rightScope = BigInt(pair.right.shard_id);
        } else {
          leftScope = parseStrictPositiveU64(mergeManualLeft, 'Left shard');
          rightScope = parseStrictPositiveU64(mergeManualRight, 'Right shard');
        }
        const targetScope = parseStrictPositiveU64(mergeTargetId, 'Target shard');
        if (leftScope === rightScope || targetScope === leftScope || targetScope === rightScope) {
          throw new Error('Shard IDs must be distinct.');
        }
        if (mergeTargetNodes.length === 0) throw new Error('Select at least one voter node.');
        rawJson = `{"merge":{"left_scope":${leftScope},"right_scope":${rightScope},"target_scope":${targetScope},"target_nodes":${formatBigArray(mergeTargetNodes.map(BigInt))}}}`;
        label = `Merge #${leftScope} + #${rightScope} → #${targetScope}`;
      } else if (drawer === 'rebalance') {
        const scope = parseStrictPositiveU64(rebScope, 'Shard ID');
        const finalNodes = mergeNodeLists(rebNodes, rebExtra);
        if (finalNodes.length === 0) throw new Error('Select at least one node.');
        rawJson = `{"rebalance":[{"scope":${scope},"nodes":${formatBigArray(finalNodes)}}]}`;
        label = `Rebalance #${scope}`;
      } else if (drawer === 'owner') {
        endpoint = '/v1/admin/owner';
        const scope = parseStrictPositiveU64(ownerScope, 'Shard ID');
        const node = parseStrictPositiveU64(ownerTargetNode, 'Target node');
        const host = ownerHost.trim();
        if (!host) throw new Error('Host is required.');
        const port = parseStrictPort(ownerPort);
        rawJson = `{"scope":${scope},"target":{"node":${node},"host":${JSON.stringify(host)},"port":${port}}}`;
        label = `Transfer #${scope} → Node ${node}`;
      } else if (drawer === 'quorum') {
        endpoint = '/v1/admin/membership';
        const voters = mergeNodeLists(memVoters, memExtra);
        if (voters.length === 0) throw new Error('Select at least one voter.');
        const learners = parseNodeIdCsv(memLearners);
        const vset = new Set(voters);
        for (const l of learners) if (vset.has(l)) throw new Error(`Node ${l} cannot be both voter and learner.`);
        rawJson = learners.length > 0
          ? `{"voters":${formatBigArray(voters)},"learners":${formatBigArray(learners)}}`
          : `{"voters":${formatBigArray(voters)}}`;
        label = `Quorum → ${formatBigArray(voters)}`;
      } else {
        endpoint = `/v1/admin/${rawEndpoint}`;
        JSON.parse(rawBody);
        rawJson = rawBody;
        label = `POST ${endpoint}`;
      }
    } catch (err) {
      setDrawerErr(err instanceof Error ? err.message : 'Invalid input');
      return;
    }

    setSubmitting(true);
    try {
      const res = await apiRequest<Record<string, unknown>>('POST', endpoint, rawJson);
      setDrawer(null);
      onSuccess(`${label} (${String(res.phase ?? 'accepted')})`);
      onJobsChanged();
      onRefreshCluster();
    } catch (err) {
      const msg = err instanceof ApiError ? `${err.code}${err.detail ? `: ${err.detail}` : ''}` : 'Operation failed';
      setDrawerErr(msg);
      onError(msg);
    } finally {
      setSubmitting(false);
    }
  };

  const voterCount = useMemo(() => {
    try {
      return mergeNodeLists(memVoters, memExtra).length;
    } catch {
      return memVoters.length;
    }
  }, [memVoters, memExtra]);

  const unhealthyShardCount = useMemo(
    () => shards.filter((s) => s.fenced || s.frozen || s.leader <= 0).length,
    [shards],
  );

  const visibleGroups = useMemo(() => {
    const q = kindFilter.trim().toLowerCase();
    return groupedByKind
      .map((grp) => {
        if (q && !grp.kind.toLowerCase().includes(q) && !grp.shards.some((s) => String(s.shard_id).includes(q))) {
          return null;
        }
        const filtered = unhealthyOnly
          ? grp.shards.filter((s) => s.fenced || s.frozen || s.leader <= 0)
          : grp.shards;
        if (filtered.length === 0) return null;
        return { ...grp, shards: filtered };
      })
      .filter((g): g is NonNullable<typeof g> => g !== null);
  }, [groupedByKind, kindFilter, unhealthyOnly]);

  const allCollapsed = visibleGroups.length > 0 && visibleGroups.every((g) => !!collapsedKinds[g.kind]);

  return (
    <div className="panel">
      {/* Clean Read-First Header Bar */}
      <div className="panel-head" style={{ flexWrap: 'wrap', gap: 10 }}>
        <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
          {nodes.map((n) => (
            <div key={n.node_id} className="ops-node-chip">
              <span className={`status-dot ${!n.alive ? 'red' : n.ready ? 'green' : 'yellow'}`} />
              <strong>Node {n.node_id}</strong>
              {n.node_id === cluster?.meta_leader && <span className="badge badge-blue">Meta</span>}
            </div>
          ))}
          {nodes.length === 0 && (
            <span className="muted" style={{ fontSize: 12.5 }}>
              {loadingCluster ? 'Loading…' : 'Topology actions'}
            </span>
          )}
        </div>

        <div className="row" style={{ gap: 6, flexWrap: 'wrap' }}>
          {groupedByKind.length > 0 && (
            <>
              <div style={{ position: 'relative' }}>
                <Search size={12} className="muted" style={{ position: 'absolute', left: 8, top: '50%', transform: 'translateY(-50%)', pointerEvents: 'none' }} />
                <input
                  id="topo-kind-filter"
                  name="topo_filter"
                  aria-label="Filter collections or shard IDs"
                  placeholder="Filter…"
                  value={kindFilter}
                  onChange={(e) => setKindFilter(e.target.value)}
                  style={{ width: 135, padding: '3px 8px 3px 24px', fontSize: 12 }}
                />
              </div>
              <button
                type="button"
                className={`filter-pill ${unhealthyOnly ? 'active' : ''}`}
                onClick={() => setUnhealthyOnly((v) => !v)}
              >
                Unhealthy ({unhealthyShardCount})
              </button>
              {visibleGroups.length > 1 && (
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={() => {
                    const next: Record<string, boolean> = {};
                    for (const g of visibleGroups) next[g.kind] = !allCollapsed;
                    setCollapsedKinds(next);
                  }}
                >
                  {allCollapsed ? 'Expand all' : 'Collapse all'}
                </button>
              )}
            </>
          )}
          <button type="button" className="btn btn-sm" onClick={openMerge} disabled={cluster !== null && mergePairs.length === 0}>
            <Merge size={12} /> Merge
          </button>
          <button type="button" className="btn btn-sm" onClick={openQuorum}>
            <Users size={12} /> Quorum
          </button>
          <button type="button" className="btn btn-sm" onClick={() => { setDrawerErr(null); setDrawer('raw'); }}>
            <Code2 size={12} /> Raw
          </button>
          <button type="button" className="btn btn-ghost btn-icon" aria-label="Refresh shards" onClick={onRefreshCluster} disabled={loadingCluster}>
            <RefreshCw size={13} />
          </button>
        </div>
      </div>

      {/* Live Keyspace & Shard Map */}
      {visibleGroups.length === 0 ? (
        <div className="empty-state">
          <strong>{loadingCluster ? 'Loading shards…' : groupedByKind.length === 0 ? 'No shards allocated' : 'No matching shards'}</strong>
        </div>
      ) : (
        <div>
          {visibleGroups.map((grp) => {
            const isCollapsed = !!collapsedKinds[grp.kind];
            return (
              <div key={grp.kind} className="shard-collection-group">
                <div className="row" style={{ justifyContent: 'space-between' }}>
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    style={{ padding: '2px 6px 2px 2px', gap: 6 }}
                    aria-expanded={!isCollapsed}
                    onClick={() => setCollapsedKinds((p) => ({ ...p, [grp.kind]: !p[grp.kind] }))}
                  >
                    {isCollapsed ? <ChevronRight size={13} /> : <ChevronDown size={13} />}
                    <strong className="mono" style={{ fontSize: 13.5 }}>{grp.kind}</strong>
                    <span className="muted tabular" style={{ fontSize: 12, fontWeight: 400 }}>
                      {grp.shards.length} shard{grp.shards.length === 1 ? '' : 's'} · {grp.totalDocs.toLocaleString()} docs
                    </span>
                  </button>
                </div>

                <div className="shard-range-strip">
                  {grp.shards.map((sh) => {
                    const lo = keyspacePct(toClampedU64(sh.range_first, 0n));
                    const hi = keyspacePct(toClampedU64(sh.range_last, U64_MAX));
                    return (
                      <button
                        key={sh.shard_id}
                        type="button"
                        className="shard-range-block"
                        style={{ left: `${lo}%`, width: `${Math.max(3, hi - lo)}%` }}
                        title={`#${sh.shard_id} [${lo.toFixed(0)}%–${hi.toFixed(0)}%] · Leader Node ${sh.leader} · ${sh.live_docs} docs`}
                        onClick={() => openSplit(sh)}
                      >
                        #{sh.shard_id}
                      </button>
                    );
                  })}
                </div>

                {!isCollapsed && (
                  <div className="table-wrap">
                    <table className="data-table">
                      <tbody>
                        {grp.shards.map((sh) => (
                          <tr key={sh.shard_id}>
                            <td className="mono nowrap" style={{ width: 90, fontWeight: 600 }}>#{sh.shard_id}</td>
                            <td className="mono muted tabular nowrap" style={{ width: 110 }}>{formatRangePct(sh)}</td>
                            <td style={{ width: 120 }}><span className="badge badge-blue">Node {sh.leader}</span></td>
                            <td className="mono muted nowrap" style={{ width: 120 }}>voters [{sh.voters.join(', ')}]</td>
                            <td className="tabular muted">{sh.live_docs.toLocaleString()} docs</td>
                            <td style={{ textAlign: 'right' }}>
                              <div className="row" style={{ justifyContent: 'flex-end', gap: 6 }}>
                                <button type="button" className="btn btn-sm" onClick={() => openSplit(sh)}>
                                  <Split size={11} /> Split
                                </button>
                                <button type="button" className="btn btn-sm" onClick={() => openRebalance(sh)}>
                                  <Scale size={11} /> Rebalance
                                </button>
                                <button type="button" className="btn btn-sm" onClick={() => openTransfer(sh)}>
                                  <ArrowRightLeft size={11} /> Transfer
                                </button>
                              </div>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      {/* Contextual Action Drawer */}
      <Drawer
        open={drawer !== null}
        width={480}
        title={
          drawer === 'split'
            ? `Split Shard #${splitSource}`
            : drawer === 'merge'
              ? 'Merge Adjacent Shards'
              : drawer === 'rebalance'
                ? `Rebalance Shard #${rebScope}`
                : drawer === 'owner'
                  ? `Transfer Leader — #${ownerScope}`
                  : drawer === 'quorum'
                    ? 'Meta-Raft Quorum Voters'
                    : 'Raw Topology API'
        }
        onClose={() => {
          if (!submitting) setDrawer(null);
        }}
        footer={
          <>
            <button type="button" className="btn" disabled={submitting} onClick={() => setDrawer(null)}>Cancel</button>
            <button type="button" className="btn btn-primary" disabled={submitting} onClick={() => void executeDrawer()}>
              <Play size={12} /> {submitting ? 'Executing…' : 'Execute'}
            </button>
          </>
        }
      >
        {drawerErr && <div className="alert alert-error">{drawerErr}</div>}

        {drawer === 'split' && (
          <>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
              <div className="field">
                <label htmlFor="d-split-left">Left Child ID</label>
                <input id="d-split-left" name="split_left_id" className="mono" value={splitLeftId} onChange={(e) => setSplitLeftId(e.target.value)} />
              </div>
              <div className="field">
                <label htmlFor="d-split-right">Right Child ID</label>
                <input id="d-split-right" name="split_right_id" className="mono" value={splitRightId} onChange={(e) => setSplitRightId(e.target.value)} />
              </div>
            </div>
            <div className="field">
              <label htmlFor="d-split-key">Split Key (u64 midpoint)</label>
              <input id="d-split-key" name="split_key" className="mono" value={splitKey} onChange={(e) => setSplitKey(e.target.value)} />
            </div>
            <div className="field">
              <div className="field-label">Left Voters (#{splitLeftId})</div>
              <div className="row" style={{ gap: 6, flexWrap: 'wrap' }}>
                {(nodes.length > 0 ? nodes.map((n) => n.node_id) : [1]).map((nid) => {
                  const on = splitLeftNodes.includes(nid);
                  return (
                    <button key={nid} type="button" aria-pressed={on} className={`flag-toggle ${on ? 'on' : ''}`} onClick={() => setSplitLeftNodes((p) => toggleNode(p, nid))}>
                      {on && <Check size={11} />} Node {nid}
                    </button>
                  );
                })}
              </div>
            </div>
            <div className="field">
              <div className="field-label">Right Voters (#{splitRightId})</div>
              <div className="row" style={{ gap: 6, flexWrap: 'wrap' }}>
                {(nodes.length > 0 ? nodes.map((n) => n.node_id) : [1]).map((nid) => {
                  const on = splitRightNodes.includes(nid);
                  return (
                    <button key={nid} type="button" aria-pressed={on} className={`flag-toggle ${on ? 'on' : ''}`} onClick={() => setSplitRightNodes((p) => toggleNode(p, nid))}>
                      {on && <Check size={11} />} Node {nid}
                    </button>
                  );
                })}
              </div>
            </div>
          </>
        )}

        {drawer === 'merge' && (
          <>
            {mergePairs.length > 0 ? (
              <div className="field">
                <label htmlFor="d-merge-pair">Adjacent Pair</label>
                <select id="d-merge-pair" name="merge_pair" value={mergePairKey} onChange={(e) => setMergePairKey(e.target.value)}>
                  {mergePairs.map((p) => (
                    <option key={p.key} value={p.key}>
                      {p.kind}: #{p.left.shard_id} [{formatRangePct(p.left)}] + #{p.right.shard_id} [{formatRangePct(p.right)}]
                    </option>
                  ))}
                </select>
              </div>
            ) : (
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
                <div className="field">
                  <label htmlFor="d-merge-l">Left Shard ID</label>
                  <input id="d-merge-l" name="merge_left_id" className="mono" value={mergeManualLeft} onChange={(e) => setMergeManualLeft(e.target.value)} />
                </div>
                <div className="field">
                  <label htmlFor="d-merge-r">Right Shard ID</label>
                  <input id="d-merge-r" name="merge_right_id" className="mono" value={mergeManualRight} onChange={(e) => setMergeManualRight(e.target.value)} />
                </div>
              </div>
            )}
            <div className="field">
              <label htmlFor="d-merge-target">Merged Shard ID</label>
              <input id="d-merge-target" name="merge_target_id" className="mono" value={mergeTargetId} onChange={(e) => setMergeTargetId(e.target.value)} />
            </div>
            <div className="field">
              <div className="field-label">Voters</div>
              <div className="row" style={{ gap: 6, flexWrap: 'wrap' }}>
                {(nodes.length > 0 ? nodes.map((n) => n.node_id) : [1]).map((nid) => {
                  const on = mergeTargetNodes.includes(nid);
                  return (
                    <button key={nid} type="button" aria-pressed={on} className={`flag-toggle ${on ? 'on' : ''}`} onClick={() => setMergeTargetNodes((p) => toggleNode(p, nid))}>
                      {on && <Check size={11} />} Node {nid}
                    </button>
                  );
                })}
              </div>
            </div>
          </>
        )}

        {drawer === 'rebalance' && (
          <>
            <div className="field">
              <div className="field-label">Replica Nodes</div>
              <div className="row" style={{ gap: 6, flexWrap: 'wrap', marginBottom: 8 }}>
                {(nodes.length > 0 ? nodes.map((n) => n.node_id) : [1]).map((nid) => {
                  const on = rebNodes.includes(nid);
                  return (
                    <button key={nid} type="button" aria-pressed={on} className={`flag-toggle ${on ? 'on' : ''}`} onClick={() => setRebNodes((p) => toggleNode(p, nid))}>
                      {on && <Check size={11} />} Node {nid}
                    </button>
                  );
                })}
              </div>
              <input
                id="d-reb-extra"
                name="rebalance_extra_nodes"
                className="mono"
                aria-label="Additional replica node IDs"
                placeholder="Additional node IDs (e.g. 2, 3)"
                value={rebExtra}
                onChange={(e) => setRebExtra(e.target.value)}
              />
            </div>
          </>
        )}

        {drawer === 'owner' && (
          <>
            <div className="field">
              <label htmlFor="d-own-node">Target Node ID</label>
              <input id="d-own-node" name="owner_target_node" className="mono" value={ownerTargetNode} onChange={(e) => setOwnerTargetNode(e.target.value)} />
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: 10 }}>
              <div className="field">
                <label htmlFor="d-own-host">Host</label>
                <input id="d-own-host" name="owner_host" className="mono" value={ownerHost} onChange={(e) => setOwnerHost(e.target.value)} />
              </div>
              <div className="field">
                <label htmlFor="d-own-port">Native Port</label>
                <input id="d-own-port" name="owner_port" className="mono" value={ownerPort} onChange={(e) => setOwnerPort(e.target.value)} />
              </div>
            </div>
          </>
        )}

        {drawer === 'quorum' && (
          <>
            <div className="field">
              <div className="field-label">Active Nodes</div>
              <div className="row" style={{ gap: 6, flexWrap: 'wrap' }}>
                {(nodes.length > 0 ? nodes.map((n) => n.node_id) : [1]).map((nid) => {
                  const on = memVoters.includes(nid);
                  return (
                    <button key={nid} type="button" aria-pressed={on} className={`flag-toggle ${on ? 'on' : ''}`} onClick={() => setMemVoters((p) => toggleNode(p, nid))}>
                      {on && <Check size={11} />} Node {nid}
                    </button>
                  );
                })}
              </div>
            </div>
            <div className="field">
              <label htmlFor="d-mem-extra">Additional Voters (optional)</label>
              <input id="d-mem-extra" name="mem_extra_voters" className="mono" placeholder="2, 3" value={memExtra} onChange={(e) => setMemExtra(e.target.value)} />
            </div>
            <div className="field">
              <label htmlFor="d-mem-learners">Learners (optional)</label>
              <input id="d-mem-learners" name="mem_learners" className="mono" placeholder="4" value={memLearners} onChange={(e) => setMemLearners(e.target.value)} />
            </div>
            <div className="ops-preview-box row" style={{ gap: 8, fontSize: 12.5 }}>
              {voterCount === 0 || voterCount % 2 === 0 ? (
                <AlertTriangle size={14} style={{ color: voterCount === 0 ? 'var(--danger)' : 'var(--warn)' }} />
              ) : (
                <CheckCircle2 size={14} style={{ color: 'var(--ok)' }} />
              )}
              <span>
                {voterCount} voter{voterCount === 1 ? '' : 's'} · tolerates {Math.max(0, Math.floor((voterCount - 1) / 2))} failure{Math.floor((voterCount - 1) / 2) === 1 ? '' : 's'}
              </span>
            </div>
          </>
        )}

        {drawer === 'raw' && (
          <>
            <div className="field">
              <label htmlFor="d-raw-ep">Endpoint</label>
              <select id="d-raw-ep" name="raw_endpoint" className="mono" value={rawEndpoint} onChange={(e) => setRawEndpoint(e.target.value as typeof rawEndpoint)}>
                <option value="layout">POST /v1/admin/layout</option>
                <option value="owner">POST /v1/admin/owner</option>
                <option value="membership">POST /v1/admin/membership</option>
              </select>
            </div>
            <div className="field">
              <label htmlFor="d-raw-json">JSON Payload</label>
              <textarea id="d-raw-json" name="raw_payload" className="code" rows={10} value={rawBody} onChange={(e) => setRawBody(e.target.value)} />
            </div>
          </>
        )}
      </Drawer>
    </div>
  );
};
