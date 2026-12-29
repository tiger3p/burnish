import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Users,
  Shield,
  KeyRound,
  ScrollText,
  Plus,
  Key,
  Copy,
  Check,
  X,
  RefreshCw,
} from 'lucide-react';
import { ApiError, apiRequest, formatTimestampMs, formatTimestampNs } from '../api/client';
import {
  type ApiKeyView,
  type KindRule,
  type LogListResult,
  type RoleView,
  type UserView,
} from '../api/types';
import { useAuth } from '../auth/AuthContext';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { useToast } from '../components/ToastContext';
import { SecurityApiKeyDrawer, SecurityRoleDrawer, SecurityUserDrawer } from './SecurityDrawers';

type SecurityTab = 'users' | 'roles' | 'apikeys' | 'logs';

interface SecurityPageProps {
  initialTab?: string;
  onTabChange?: (tab: SecurityTab) => void;
}

interface PendingConfirm {
  title: string;
  description: string;
  confirmLabel: string;
  danger: boolean;
  run: () => Promise<void>;
}

export const SecurityPage: React.FC<SecurityPageProps> = ({ initialTab, onTabChange }) => {
  const { principal, hasClusterPerm } = useAuth();
  const toast = useToast();
  const canSecurity = hasClusterPerm('cluster.security');
  const canAudit = hasClusterPerm('audit.read');
  const isUserPrincipal = principal?.principal_type === 'user';
  const [apiKeysForbidden, setApiKeysForbidden] = useState(false);
  const apiKeysForbiddenRef = useRef(false);
  const canApiKeys = (canSecurity || isUserPrincipal) && !apiKeysForbidden;

  useEffect(() => {
    apiKeysForbiddenRef.current = false;
    setApiKeysForbidden(false);
  }, [principal]);

  const defaultTab: SecurityTab = canSecurity ? 'users' : canApiKeys ? 'apikeys' : 'logs';
  const resolveTab = (t?: string): SecurityTab => {
    if (t === 'users' && canSecurity) return 'users';
    if (t === 'roles' && canSecurity) return 'roles';
    if (t === 'apikeys' && canApiKeys) return 'apikeys';
    if (t === 'logs' && canAudit) return 'logs';
    return defaultTab;
  };

  const [tab, setTab] = useState<SecurityTab>(resolveTab(initialTab));
  const [confirmState, setConfirmState] = useState<PendingConfirm | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);
  const [confirmErr, setConfirmErr] = useState<string | null>(null);
  const [users, setUsers] = useState<UserView[]>([]);
  const [roles, setRoles] = useState<RoleView[]>([]);
  const [apiKeys, setApiKeys] = useState<ApiKeyView[]>([]);
  const [logs, setLogs] = useState<LogListResult | null>(null);
  const [logStream, setLogStream] = useState<'audit' | 'slow'>('audit');
  const [logLimit, setLogLimit] = useState(100);
  const [logFilter, setLogFilter] = useState('');
  const [logQuickFilter, setLogQuickFilter] = useState<'all' | 'denied' | 'slow' | 'mutations'>('all');
  const [expandedLogIdx, setExpandedLogIdx] = useState<number | null>(null);

  const [error, setError] = useState<string | null>(null);
  const [drawerError, setDrawerError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [mintedSecret, setMintedSecret] = useState<string | null>(null);
  const [copiedSecret, setCopiedSecret] = useState(false);

  // Slide-over drawers
  const [userDrawerOpen, setUserDrawerOpen] = useState(false);
  const [roleDrawerOpen, setRoleDrawerOpen] = useState(false);
  const [keyDrawerOpen, setKeyDrawerOpen] = useState(false);

  // User form
  const [uName, setUName] = useState('');
  const [uPass, setUPass] = useState('');
  const [uRoles, setURoles] = useState<string[]>(['viewer']);
  const [uEnabled, setUEnabled] = useState(true);

  // Role form
  const [rName, setRName] = useState('');
  const [rDesc, setRDesc] = useState('');
  const [rPerms, setRPerms] = useState<string[]>(['cluster.monitor']);
  const [rKinds, setRKinds] = useState<KindRule[]>([{ pattern: '*', actions: ['read'] }]);

  // API Key form (supports multiple kind rules!)
  const [kName, setKName] = useState('');
  const [kPerms, setKPerms] = useState<string[]>([]);
  const [kKinds, setKKinds] = useState<KindRule[]>([{ pattern: '*', actions: ['read'] }]);
  const [kTtlHours, setKTtlHours] = useState(24);

  const loadSecurity = useCallback(async () => {
    const wantApiKeys = (canSecurity || isUserPrincipal) && !apiKeysForbiddenRef.current;
    if (!canSecurity && !wantApiKeys) return;
    setError(null);
    if (canSecurity) {
      try {
        const [uRes, rRes] = await Promise.all([
          apiRequest<{ users: UserView[] }>('GET', '/v1/security/users'),
          apiRequest<{ roles: RoleView[] }>('GET', '/v1/security/roles'),
        ]);
        setUsers(uRes.users);
        setRoles(rRes.roles);
      } catch (err) {
        setError(err instanceof ApiError ? `${err.code}${err.detail ? `: ${err.detail}` : ''}` : 'Failed to load IAM data');
      }
    }
    if (wantApiKeys) {
      try {
        const kRes = await apiRequest<{ api_keys: ApiKeyView[] }>('GET', '/v1/security/api-keys');
        setApiKeys(kRes.api_keys);
      } catch (err) {
        if (err instanceof ApiError && err.status === 403 && principal?.principal_type === 'static') {
          apiKeysForbiddenRef.current = true;
          setApiKeysForbidden(true);
          setApiKeys([]);
          setTab((cur) => (cur === 'apikeys' ? (canSecurity ? 'users' : canAudit ? 'logs' : cur) : cur));
        } else {
          setError(err instanceof ApiError ? `${err.code}${err.detail ? `: ${err.detail}` : ''}` : 'Failed to load API keys');
        }
      }
    }
  }, [canSecurity, isUserPrincipal, canAudit, principal]);

  const loadLogs = useCallback(async () => {
    if (!canAudit) return;
    setError(null);
    try {
      const res = await apiRequest<LogListResult>('GET', `/v1/admin/logs/${logStream}?limit=${logLimit}`);
      setLogs(res);
      setExpandedLogIdx(null);
    } catch (err) {
      setError(err instanceof ApiError ? `${err.code}${err.detail ? `: ${err.detail}` : ''}` : 'Failed to load logs');
    }
  }, [canAudit, logStream, logLimit]);

  useEffect(() => {
    void loadSecurity();
  }, [loadSecurity]);

  useEffect(() => {
    if (tab === 'logs') void loadLogs();
  }, [tab, loadLogs]);

  useEffect(() => {
    if (initialTab) setTab(resolveTab(initialTab));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialTab]);

  const switchTab = (next: SecurityTab) => {
    setTab(next);
    onTabChange?.(next);
    setNotice(null);
    setError(null);
    if (next !== 'apikeys') setMintedSecret(null);
  };

  const openUserDrawer = (existing?: UserView) => {
    setDrawerError(null);
    if (existing) {
      setUName(existing.username);
      setUPass('');
      setURoles(existing.roles);
      setUEnabled(existing.enabled);
    } else {
      setUName('');
      setUPass('');
      setURoles(['viewer']);
      setUEnabled(true);
    }
    setUserDrawerOpen(true);
  };

  const closeUserDrawer = () => {
    setUPass('');
    setDrawerError(null);
    setUserDrawerOpen(false);
  };

  const saveUser = async (e?: React.FormEvent) => {
    e?.preventDefault();
    const trimmed = uName.trim();
    if (!trimmed) {
      setDrawerError('Username is required.');
      return;
    }
    setDrawerError(null);
    setNotice(null);
    try {
      const body: Record<string, unknown> = { enabled: uEnabled, roles: uRoles };
      if (uPass) body.password = uPass;
      await apiRequest('PUT', `/v1/security/users/${encodeURIComponent(trimmed)}`, body);
      setNotice(`Saved user "${trimmed}".`);
      closeUserDrawer();
      await loadSecurity();
    } catch (err) {
      setDrawerError(err instanceof Error ? err.message : 'Save user failed');
    }
  };

  const openConfirm = (cfg: PendingConfirm) => {
    setConfirmErr(null);
    setConfirmState(cfg);
  };

  const runConfirm = async () => {
    if (!confirmState) return;
    setConfirmBusy(true);
    setConfirmErr(null);
    try {
      await confirmState.run();
      setConfirmState(null);
    } catch (err) {
      setConfirmErr(err instanceof Error ? err.message : 'Action failed');
    } finally {
      setConfirmBusy(false);
    }
  };

  const deleteUser = (username: string) => {
    openConfirm({
      title: `Delete User "${username}"`,
      description: `Permanently delete user "${username}" and invalidate their active sessions?`,
      confirmLabel: 'Delete User',
      danger: true,
      run: async () => {
        setError(null);
        await apiRequest('DELETE', `/v1/security/users/${encodeURIComponent(username)}`);
        setNotice(`Deleted user "${username}".`);
        await loadSecurity();
      },
    });
  };

  const openRoleDrawer = (existing?: RoleView) => {
    setDrawerError(null);
    if (existing) {
      setRName(existing.name);
      setRDesc(existing.description);
      setRPerms([...existing.cluster_perms]);
      setRKinds(existing.kinds.map((k) => ({ pattern: k.pattern, actions: [...k.actions] })));
    } else {
      setRName('');
      setRDesc('');
      setRPerms(['cluster.monitor']);
      setRKinds([{ pattern: '*', actions: ['read'] }]);
    }
    setRoleDrawerOpen(true);
  };

  const saveRole = async (e?: React.FormEvent) => {
    e?.preventDefault();
    const trimmed = rName.trim();
    if (!trimmed) {
      setDrawerError('Role name is required.');
      return;
    }
    setDrawerError(null);
    setNotice(null);
    try {
      await apiRequest('PUT', `/v1/security/roles/${encodeURIComponent(trimmed)}`, {
        description: rDesc,
        cluster_perms: rPerms,
        kinds: rKinds.filter((k) => k.pattern.trim().length > 0 && k.actions.length > 0),
      });
      setNotice(`Saved role "${trimmed}".`);
      setRoleDrawerOpen(false);
      await loadSecurity();
    } catch (err) {
      setDrawerError(err instanceof Error ? err.message : 'Save role failed');
    }
  };

  const deleteRole = (name: string) => {
    openConfirm({
      title: `Delete Role "${name}"`,
      description: `Remove custom RBAC role "${name}" from Meta-Raft?`,
      confirmLabel: 'Delete Role',
      danger: true,
      run: async () => {
        setError(null);
        await apiRequest('DELETE', `/v1/security/roles/${encodeURIComponent(name)}`);
        setNotice(`Deleted role "${name}".`);
        await loadSecurity();
      },
    });
  };

  const createApiKey = async (e?: React.FormEvent) => {
    e?.preventDefault();
    const trimmed = kName.trim();
    if (!trimmed) {
      setDrawerError('API key name is required.');
      return;
    }
    if (!Number.isFinite(kTtlHours) || kTtlHours < 0) {
      setDrawerError('TTL hours must be 0 or a positive number.');
      return;
    }
    setDrawerError(null);
    setNotice(null);
    setMintedSecret(null);
    setCopiedSecret(false);
    try {
      const ttlMs = kTtlHours > 0 ? Math.round(kTtlHours * 3600 * 1000) : 0;
      const res = await apiRequest<{ api_key: ApiKeyView; secret: string }>('POST', '/v1/security/api-keys', {
        name: trimmed,
        cluster_perms: kPerms,
        kinds: kKinds.filter((k) => k.pattern.trim().length > 0 && k.actions.length > 0),
        ttl_ms: ttlMs,
      });
      setMintedSecret(res.secret);
      setNotice(`Created API key "${res.api_key.name}" (${res.api_key.id}). Copy the secret now — it will never be shown again.`);
      setKName('');
      setKeyDrawerOpen(false);
      await loadSecurity();
    } catch (err) {
      setDrawerError(err instanceof Error ? err.message : 'Create API key failed');
    }
  };

  const revokeApiKey = (id: string) => {
    openConfirm({
      title: `Revoke API Key "${id}"`,
      description: `Revoke API key "${id}" immediately across all nodes? Clients using this secret will receive HTTP 401.`,
      confirmLabel: 'Revoke Key',
      danger: true,
      run: async () => {
        setError(null);
        await apiRequest('DELETE', `/v1/security/api-keys/${encodeURIComponent(id)}`);
        setNotice(`Revoked API key "${id}".`);
        await loadSecurity();
      },
    });
  };

  const rotateEncryption = () => {
    openConfirm({
      title: 'Rotate At-Rest Encryption Key',
      description: 'Rotate the active cluster Data Encryption Key (DEK) revision across all nodes? Existing data stays readable while new segments use the rotated key.',
      confirmLabel: 'Rotate Key',
      danger: false,
      run: async () => {
        setError(null);
        const res = await apiRequest<{ active_key_id?: number; keyring_revision?: number; algorithm?: string }>('POST', '/v1/admin/encryption/rotate', {});
        setNotice(`Encryption key rotated (active_key_id=${res.active_key_id ?? 'ok'}, rev=${res.keyring_revision ?? '-'}, cipher=${res.algorithm ?? '-'}).`);
      },
    });
  };

  const visibleLogs = useMemo(() => {
    const list = logs?.entries ?? [];
    return list.filter((entry) => {
      if (logQuickFilter === 'denied') {
        const out = String(entry.outcome ?? 'ok').toLowerCase();
        if (out === 'ok' || out === 'allowed' || out === 'succeeded') return false;
      } else if (logQuickFilter === 'slow') {
        const dur = typeof entry.duration_ms === 'number' ? entry.duration_ms : 0;
        if (dur < 50 && logStream !== 'slow') return false;
      } else if (logQuickFilter === 'mutations') {
        const m = String(entry.method ?? entry.action ?? entry.event ?? '').toLowerCase();
        if (!/(put|post|patch|delete|create|update|drop|revoke|rotate|backup|restore|mutate|write)/.test(m)) return false;
      }
      if (!logFilter.trim()) return true;
      return JSON.stringify(entry).toLowerCase().includes(logFilter.toLowerCase());
    });
  }, [logs, logFilter, logQuickFilter, logStream]);

  return (
    <div>
      <div className="page-header">
        <h1>Access</h1>
        <div className="row" style={{ gap: 8 }}>
          {canSecurity && tab !== 'logs' && (
            <button type="button" className="btn btn-sm" onClick={() => void rotateEncryption()}>
              <Key size={12} /> Rotate DEK
            </button>
          )}
          {tab === 'users' && canSecurity && (
            <button type="button" className="btn btn-primary btn-sm" onClick={() => openUserDrawer()}>
              <Plus size={13} /> New User
            </button>
          )}
          {tab === 'roles' && canSecurity && (
            <button type="button" className="btn btn-primary btn-sm" onClick={() => openRoleDrawer()}>
              <Plus size={13} /> New Role
            </button>
          )}
          {tab === 'apikeys' && isUserPrincipal && (
            <button type="button" className="btn btn-primary btn-sm" onClick={() => { setDrawerError(null); setKeyDrawerOpen(true); }}>
              <Plus size={13} /> New API Key
            </button>
          )}
        </div>
      </div>

      <div className="tabs">
        {canSecurity && (
          <button type="button" className={`tab ${tab === 'users' ? 'active' : ''}`} onClick={() => switchTab('users')}>
            <Users size={13} /> Users <span className="tab-count">{users.length}</span>
          </button>
        )}
        {canSecurity && (
          <button type="button" className={`tab ${tab === 'roles' ? 'active' : ''}`} onClick={() => switchTab('roles')}>
            <Shield size={13} /> Roles <span className="tab-count">{roles.length}</span>
          </button>
        )}
        {canApiKeys && (
          <button type="button" className={`tab ${tab === 'apikeys' ? 'active' : ''}`} onClick={() => switchTab('apikeys')}>
            <KeyRound size={13} /> API Keys <span className="tab-count">{apiKeys.length}</span>
          </button>
        )}
        {canAudit && (
          <button type="button" className={`tab ${tab === 'logs' ? 'active' : ''}`} onClick={() => switchTab('logs')}>
            <ScrollText size={13} /> Audit &amp; Slow Logs
          </button>
        )}
      </div>

      {error && (
        <div className="alert alert-error">
          <span>{error}</span>
          <button type="button" className="alert-dismiss" onClick={() => setError(null)} aria-label="Dismiss"><X size={14} /></button>
        </div>
      )}
      {notice && (
        <div className="alert alert-ok">
          <span>{notice}</span>
          <button type="button" className="alert-dismiss" onClick={() => setNotice(null)} aria-label="Dismiss"><X size={14} /></button>
        </div>
      )}
      {mintedSecret && (
        <div className="alert alert-warn">
          <div className="row" style={{ gap: 8 }}>
            <strong>One-Time API Key Secret:</strong>
            <code className="chip" style={{ userSelect: 'all', fontWeight: 600 }}>{mintedSecret}</code>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => {
                if (navigator.clipboard?.writeText) {
                  void navigator.clipboard.writeText(mintedSecret).then(() => setCopiedSecret(true)).catch(() => {});
                }
              }}
            >
              {copiedSecret ? <><Check size={12} /> Copied</> : <><Copy size={12} /> Copy</>}
            </button>
          </div>
          <button type="button" className="alert-dismiss" onClick={() => setMintedSecret(null)} aria-label="Dismiss secret">
            <X size={14} />
          </button>
        </div>
      )}

      {/* Users Table */}
      {tab === 'users' && canSecurity && (
        <div className="panel">
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Username</th>
                  <th>Status</th>
                  <th>Assigned Roles</th>
                  <th>Updated</th>
                  <th style={{ width: 140 }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => (
                  <tr key={u.username}>
                    <td><strong>{u.username}</strong></td>
                    <td><span className={`badge ${u.enabled ? 'badge-green' : 'badge-red'}`}>{u.enabled ? 'enabled' : 'disabled'}</span></td>
                    <td>
                      <div className="row" style={{ gap: 4 }}>
                        {u.roles.map((r) => <span key={r} className="chip">{r}</span>)}
                      </div>
                    </td>
                    <td className="muted nowrap tabular">{formatTimestampMs(u.updated_at_ms)}</td>
                    <td className="nowrap">
                      <div className="row" style={{ gap: 6 }}>
                        <button type="button" className="btn btn-sm" onClick={() => openUserDrawer(u)}>Edit</button>
                        <button type="button" className="btn btn-danger btn-sm" onClick={() => void deleteUser(u.username)}>Delete</button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Roles Matrix Table */}
      {tab === 'roles' && canSecurity && (
        <div className="panel">
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Role</th>
                  <th>Cluster Permissions</th>
                  <th>Collection Kind Rules</th>
                  <th style={{ width: 130 }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {roles.map((r) => (
                  <tr key={r.name}>
                    <td className="nowrap">
                      <div className="row" style={{ gap: 6 }}>
                        <strong>{r.name}</strong>
                        {r.builtin && <span className="badge badge-blue">built-in</span>}
                      </div>
                      <div className="muted" style={{ fontSize: 11.5 }}>{r.description}</div>
                    </td>
                    <td>
                      <div className="row" style={{ gap: 4 }}>
                        {r.cluster_perms.length === 0 ? (
                          <span className="muted">none</span>
                        ) : (
                          r.cluster_perms.map((p) => <span key={p} className="chip">{p}</span>)
                        )}
                      </div>
                    </td>
                    <td>
                      <div className="row" style={{ gap: 4 }}>
                        {r.kinds.length === 0 ? (
                          <span className="muted">none</span>
                        ) : (
                          r.kinds.map((k, idx) => (
                            <span key={idx} className="badge badge-accent">
                              {k.pattern}: {k.actions.join(',')}
                            </span>
                          ))
                        )}
                      </div>
                    </td>
                    <td className="nowrap">
                      {!r.builtin ? (
                        <div className="row" style={{ gap: 6 }}>
                          <button type="button" className="btn btn-sm" onClick={() => openRoleDrawer(r)}>Edit</button>
                          <button type="button" className="btn btn-danger btn-sm" onClick={() => void deleteRole(r.name)}>Delete</button>
                        </div>
                      ) : (
                        <span className="muted" style={{ fontSize: 11.5 }}>immutable</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Scoped API Keys Table */}
      {tab === 'apikeys' && canApiKeys && (
        <div className="panel">
          {apiKeys.length === 0 ? (
            <div className="empty-state">
              <strong>No scoped API keys minted yet</strong>
              {isUserPrincipal ? 'Click "+ Mint API Key" to issue a least-privilege credential with instant cluster-wide revocation.' : ''}
            </div>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Name &amp; ID</th>
                    <th>Owner</th>
                    <th>Scoped Permissions</th>
                    <th>Status</th>
                    <th style={{ width: 96 }}>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {apiKeys.map((k) => {
                    const isExpired = !k.revoked && k.expires_at_ms > 0 && Date.now() >= k.expires_at_ms;
                    const statusClass = k.revoked ? 'badge-red' : isExpired ? 'badge-yellow' : 'badge-green';
                    const statusLabel = k.revoked ? 'revoked' : isExpired ? 'expired' : 'active';
                    return (
                    <tr key={k.id}>
                      <td>
                        <strong>{k.name}</strong>
                        <div className="muted mono" style={{ fontSize: 11 }}>{k.id}</div>
                      </td>
                      <td className="mono">{k.owner}</td>
                      <td>
                        <div className="row" style={{ gap: 4 }}>
                          {k.cluster_perms.map((p) => <span key={p} className="chip">{p}</span>)}
                          {k.kinds.map((r, i) => (
                            <span key={i} className="badge badge-accent">{r.pattern}: {r.actions.join(',')}</span>
                          ))}
                        </div>
                      </td>
                      <td><span className={`badge ${statusClass}`}>{statusLabel}</span></td>
                      <td>
                        {!k.revoked && (
                          <button type="button" className="btn btn-danger btn-sm" onClick={() => void revokeApiKey(k.id)}>
                            Revoke
                          </button>
                        )}
                      </td>
                    </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* Structured Audit & Slow Log Table */}
      {tab === 'logs' && canAudit && (
        <div className="panel">
          <div className="panel-head" style={{ flexWrap: 'wrap', gap: 10 }}>
            <div className="row" style={{ gap: 8, flexWrap: 'wrap' }}>
              <div className="segmented">
                <button type="button" className={logStream === 'audit' ? 'active' : ''} onClick={() => setLogStream('audit')}>
                  Audit Log
                </button>
                <button type="button" className={logStream === 'slow' ? 'active' : ''} onClick={() => setLogStream('slow')}>
                  Slow Queries / Writes
                </button>
              </div>
              <div className="row" style={{ gap: 5 }}>
                {(
                  [
                    ['all', 'All'],
                    ['denied', 'Denied / Err'],
                    ['mutations', 'Mutations'],
                    ['slow', 'Slow (≥50ms)'],
                  ] as const
                ).map(([id, label]) => (
                  <button
                    key={id}
                    type="button"
                    className={`filter-pill ${logQuickFilter === id ? 'active' : ''}`}
                    onClick={() => setLogQuickFilter(id)}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>
            <div className="row">
              <input
                id="sec-log-filter"
                name="log_filter"
                aria-label="Filter logs"
                placeholder="Filter principal, trace, event…"
                style={{ width: 210 }}
                value={logFilter}
                onChange={(e) => setLogFilter(e.target.value)}
              />
              <select
                id="sec-log-limit"
                name="log_limit"
                aria-label="Log entry limit"
                value={logLimit}
                onChange={(e) => setLogLimit(Number(e.target.value))}
              >
                <option value={50}>50</option>
                <option value={100}>100</option>
                <option value={250}>250</option>
                <option value={500}>500</option>
              </select>
              <button type="button" className="btn btn-sm" onClick={() => void loadLogs()}>
                <RefreshCw size={12} /> Refresh
              </button>
            </div>
          </div>

          {visibleLogs.length === 0 ? (
            <div className="empty-state">
              No {logStream} entries{logFilter || logQuickFilter !== 'all' ? ' matching filter' : ''}.
            </div>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Node</th>
                    <th>Event</th>
                    <th>Principal</th>
                    <th>Method / Kind</th>
                    <th>Outcome / Duration</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleLogs.map((entry, idx) => {
                    const tsNs = typeof entry.ts_ns === 'number' ? entry.ts_ns : 0;
                    const event = String(entry.event ?? '—');
                    const principalStr = String(entry.principal ?? '—');
                    const method = String(entry.method ?? entry.action ?? '—');
                    const kind = entry.kind ? String(entry.kind) : '';
                    const outcome = String(entry.outcome ?? 'ok');
                    const durNum = typeof entry.duration_ms === 'number' ? entry.duration_ms : null;
                    const durMs = durNum !== null ? `${durNum.toFixed(2)} ms` : null;
                    const traceId = typeof entry.trace_id === 'string' ? entry.trace_id : typeof entry.request_id === 'string' ? entry.request_id : null;
                    const isExpanded = expandedLogIdx === idx;
                    const okOutcome = outcome === 'ok' || outcome === 'allowed' || outcome === 'succeeded';

                    return (
                      <React.Fragment key={idx}>
                        <tr className="clickable" onClick={() => setExpandedLogIdx(isExpanded ? null : idx)}>
                          <td className="muted nowrap tabular" style={{ fontSize: 11.5 }}>{formatTimestampNs(tsNs)}</td>
                          <td className="mono nowrap">#{String(entry.node_id ?? '-')}</td>
                          <td className="nowrap"><span className="chip">{event}</span></td>
                          <td className="mono nowrap">{principalStr}</td>
                          <td className="mono nowrap">
                            {method}
                            {kind && <span className="muted"> · {kind}</span>}
                          </td>
                          <td className="nowrap">
                            <span className={`badge ${okOutcome ? 'badge-green' : 'badge-red'}`}>{outcome}</span>
                            {durMs && (
                              <span
                                className={`mono tabular ${durNum !== null && durNum >= 50 ? 'badge badge-yellow' : 'muted'}`}
                                style={{ marginLeft: 8, fontSize: 11.5 }}
                              >
                                {durMs}
                              </span>
                            )}
                          </td>
                        </tr>
                        {isExpanded && (
                          <tr>
                            <td colSpan={6} style={{ background: 'var(--bg-subtle)', padding: 10 }}>
                              {traceId && (
                                <div className="row" style={{ gap: 8, marginBottom: 8 }}>
                                  <span className="muted" style={{ fontSize: 11.5 }}>Trace / Request ID:</span>
                                  <code className="mono" style={{ fontSize: 11.5 }}>{traceId}</code>
                                  <button
                                    type="button"
                                    className="btn btn-sm"
                                    style={{ padding: '2px 7px', fontSize: 11 }}
                                    onClick={() => {
                                      void navigator.clipboard?.writeText(traceId).then(() => toast.info('Copied trace ID')).catch(() => {});
                                    }}
                                  >
                                    <Copy size={11} /> Copy
                                  </button>
                                </div>
                              )}
                              <pre className="code-box" style={{ maxHeight: 200 }}>{JSON.stringify(entry, null, 2)}</pre>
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
      )}

      <SecurityUserDrawer
        open={userDrawerOpen}
        drawerError={drawerError}
        roles={roles}
        uName={uName}
        uPass={uPass}
        uRoles={uRoles}
        uEnabled={uEnabled}
        onChangeName={setUName}
        onChangePass={setUPass}
        onChangeRoles={setURoles}
        onChangeEnabled={setUEnabled}
        onClose={closeUserDrawer}
        onSave={saveUser}
      />

      <SecurityRoleDrawer
        open={roleDrawerOpen}
        drawerError={drawerError}
        rName={rName}
        rDesc={rDesc}
        rPerms={rPerms}
        rKinds={rKinds}
        onChangeName={setRName}
        onChangeDesc={setRDesc}
        onChangePerms={setRPerms}
        onChangeKinds={setRKinds}
        onClose={() => { setDrawerError(null); setRoleDrawerOpen(false); }}
        onSave={saveRole}
      />

      <SecurityApiKeyDrawer
        open={keyDrawerOpen}
        drawerError={drawerError}
        kName={kName}
        kTtlHours={kTtlHours}
        kPerms={kPerms}
        kKinds={kKinds}
        onChangeName={setKName}
        onChangeTtlHours={setKTtlHours}
        onChangePerms={setKPerms}
        onChangeKinds={setKKinds}
        onClose={() => { setDrawerError(null); setKeyDrawerOpen(false); }}
        onCreate={createApiKey}
      />

      <ConfirmDialog
        open={confirmState !== null}
        title={confirmState?.title ?? ''}
        description={confirmState?.description ?? ''}
        confirmLabel={confirmState?.confirmLabel}
        danger={confirmState?.danger ?? true}
        busy={confirmBusy}
        error={confirmErr}
        onConfirm={runConfirm}
        onCancel={() => setConfirmState(null)}
      />
    </div>
  );
};
