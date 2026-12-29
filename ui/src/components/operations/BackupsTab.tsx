import React, { useEffect, useState } from 'react';
import {
  HardDriveDownload,
  ShieldCheck,
  RotateCcw,
  FolderOpen,
  Lock,
  GitCommitHorizontal,
  Plus,
  CheckCircle2,
  Check,
  AlertTriangle,
} from 'lucide-react';
import { ApiError, apiRequest, formatBytes, formatTimestampNs } from '../../api/client';
import type { BackupEntry, BackupListResult } from '../../api/types';
import { Drawer } from '../Drawer';

interface BackupsTabProps {
  onSuccess: (msg: string) => void;
  onError: (msg: string) => void;
  onJobsChanged: () => void;
}

const REPO_STORAGE_KEY = 'burnish_backup_repo';
const DEFAULT_REPO_PATH = '/tmp/burnish-backups';

export const BackupsTab: React.FC<BackupsTabProps> = ({ onSuccess, onError, onJobsChanged }) => {
  const [repoPath, setRepoPath] = useState<string>(() => {
    try {
      return localStorage.getItem(REPO_STORAGE_KEY) || DEFAULT_REPO_PATH;
    } catch {
      return DEFAULT_REPO_PATH;
    }
  });
  const [backupList, setBackupList] = useState<BackupListResult | null>(null);
  const [loadingList, setLoadingList] = useState(false);
  const [verifyingId, setVerifyingId] = useState<string | null>(null);
  const [verifiedMap, setVerifiedMap] = useState<Record<string, { valid: boolean; blobs: number; bytes: number }>>({});

  // Create Snapshot Drawer
  const [createOpen, setCreateOpen] = useState(false);
  const [createRepoPath, setCreateRepoPath] = useState('');
  const [createMode, setCreateMode] = useState<'full' | 'incremental'>('full');
  const [parentId, setParentId] = useState('');
  const [creating, setCreating] = useState(false);
  const [createErr, setCreateErr] = useState<string | null>(null);

  // Restore Drawer
  const [restoreTarget, setRestoreTarget] = useState<BackupEntry | null>(null);
  const [restoreRepoPath, setRestoreRepoPath] = useState('');
  const [restoreScope, setRestoreScope] = useState<'all' | 'selected'>('all');
  const [selectedKinds, setSelectedKinds] = useState<string[]>([]);
  const [confirmText, setConfirmText] = useState('');
  const [restoring, setRestoring] = useState(false);
  const [restoreErr, setRestoreErr] = useState<string | null>(null);

  useEffect(() => {
    try {
      if (repoPath.trim()) localStorage.setItem(REPO_STORAGE_KEY, repoPath.trim());
    } catch {
      // ignore
    }
  }, [repoPath]);

  const loadBackups = async (silent = false, pathOverride?: string) => {
    const trimmed = (pathOverride ?? repoPath).trim();
    if (!trimmed) {
      if (!silent) onError('Enter a repository path.');
      return;
    }
    setLoadingList(true);
    try {
      const res = await apiRequest<BackupListResult>('GET', `/v1/admin/backups?repo=${encodeURIComponent(trimmed)}`);
      setBackupList(res);
      setVerifiedMap({});
    } catch (err) {
      if (!silent) onError(err instanceof ApiError ? `${err.code}${err.detail ? `: ${err.detail}` : ''}` : 'Failed to list snapshots');
    } finally {
      setLoadingList(false);
    }
  };

  const openCreateDrawer = (initialParent?: string, targetRepo?: string) => {
    const resolvedRepo = (targetRepo ?? repoPath).trim();
    setCreateRepoPath(resolvedRepo);
    setCreateErr(null);
    if (initialParent) {
      setCreateMode('incremental');
      setParentId(initialParent);
    } else {
      setCreateMode('full');
      setParentId(backupList?.repo_path === resolvedRepo ? (backupList.backups[0]?.backup_id ?? '') : '');
    }
    setCreateOpen(true);
  };

  const submitCreateBackup = async () => {
    const trimmedRepo = createRepoPath.trim();
    if (!trimmedRepo) {
      setCreateErr('Repository path is required.');
      return;
    }
    if (createMode === 'incremental' && !parentId.trim()) {
      setCreateErr('Select a parent snapshot.');
      return;
    }
    setCreating(true);
    setCreateErr(null);
    try {
      const payload: Record<string, unknown> = { repo_path: trimmedRepo, wait_terminal: true };
      if (createMode === 'incremental') payload.parent_backup_id = parentId.trim();
      const res = await apiRequest<Record<string, unknown>>('POST', '/v1/admin/backup', payload);
      const phase = String(res.phase ?? '');
      const decision = typeof res.decision === 'string' ? res.decision : 'accepted';
      const detailMsg = typeof res.message === 'string' && res.message ? res.message : typeof res.detail === 'string' && res.detail ? res.detail : '';
      if (phase === 'failed' || phase === 'aborted' || phase === 'rejected' || (decision && decision !== 'accepted')) {
        setCreateErr(`Backup failed (${decision}/${phase || 'unknown'})${detailMsg ? `: ${detailMsg}` : ''}`);
        onJobsChanged();
        return;
      }
      setCreateOpen(false);
      setRepoPath(trimmedRepo);
      onSuccess(`Snapshot created (${phase || 'completed'})`);
      await loadBackups(true, trimmedRepo);
      onJobsChanged();
    } catch (err) {
      setCreateErr(err instanceof ApiError ? `${err.code}${err.detail ? `: ${err.detail}` : ''}` : 'Backup failed');
    } finally {
      setCreating(false);
    }
  };

  const verifyBackup = async (backupId?: string, targetRepo?: string) => {
    const trimmedRepo = (targetRepo ?? repoPath).trim();
    if (!trimmedRepo) {
      onError('Repository path is required.');
      return;
    }
    const key = backupId ?? '__latest__';
    setVerifyingId(key);
    try {
      const payload: Record<string, unknown> = { repo_path: trimmedRepo };
      if (backupId) payload.backup_id = backupId;
      const res = await apiRequest<{ valid: boolean; verified_blobs: number; verified_bytes: number }>(
        'POST',
        '/v1/admin/backup/verify',
        payload,
      );
      if (backupId) {
        setVerifiedMap((prev) => ({ ...prev, [backupId]: { valid: res.valid, blobs: res.verified_blobs, bytes: res.verified_bytes } }));
      }
      if (res.valid) onSuccess(`Verified ${res.verified_blobs} blobs (${formatBytes(res.verified_bytes)})`);
      else onError('Verification failed');
    } catch (err) {
      if (err instanceof ApiError && err.status === 422 && backupId) {
        setVerifiedMap((prev) => ({ ...prev, [backupId]: { valid: false, blobs: 0, bytes: 0 } }));
      }
      onError(err instanceof ApiError ? `${err.code}${err.detail ? `: ${err.detail}` : ''}` : 'Verification failed');
    } finally {
      setVerifyingId(null);
    }
  };

  const openRestoreDrawer = (b: BackupEntry, targetRepo: string) => {
    setRestoreTarget(b);
    setRestoreRepoPath(targetRepo);
    setRestoreScope('all');
    setSelectedKinds([...b.kinds]);
    setConfirmText('');
    setRestoreErr(null);
  };

  const submitRestore = async () => {
    if (!restoreTarget) return;
    const trimmedRepo = restoreRepoPath.trim();
    if (!trimmedRepo) {
      setRestoreErr('Repository path is required.');
      return;
    }
    if (confirmText.trim().toUpperCase() !== 'RESTORE') {
      setRestoreErr('Type RESTORE to confirm.');
      return;
    }
    if (restoreScope === 'selected' && selectedKinds.length === 0) {
      setRestoreErr('Select at least one collection.');
      return;
    }
    setRestoring(true);
    setRestoreErr(null);
    try {
      const payload: Record<string, unknown> = {
        repo_path: trimmedRepo,
        backup_id: restoreTarget.backup_id,
        wait_terminal: true,
      };
      if (restoreScope === 'selected') payload.kinds = selectedKinds;
      const res = await apiRequest<Record<string, unknown>>('POST', '/v1/admin/restore', payload);
      const phase = String(res.phase ?? '');
      const decision = typeof res.decision === 'string' ? res.decision : 'accepted';
      const detailMsg = typeof res.message === 'string' && res.message ? res.message : typeof res.detail === 'string' && res.detail ? res.detail : '';
      if (phase === 'failed' || phase === 'aborted' || phase === 'rejected' || (decision && decision !== 'accepted')) {
        setRestoreErr(`Restore failed (${decision}/${phase || 'unknown'})${detailMsg ? `: ${detailMsg}` : ''}`);
        onJobsChanged();
        return;
      }
      setRestoreTarget(null);
      onSuccess(`Restored snapshot ${restoreTarget.backup_id.slice(0, 12)} (${phase || 'completed'})`);
      onJobsChanged();
    } catch (err) {
      setRestoreErr(err instanceof ApiError ? `${err.code}${err.detail ? `: ${err.detail}` : ''}` : 'Restore failed');
    } finally {
      setRestoring(false);
    }
  };

  const snapshots = backupList?.backups ?? [];

  return (
    <div className="panel">
      {/* Clean Single-Row Repository Toolbar */}
      <div className="panel-head" style={{ gap: 10, flexWrap: 'wrap' }}>
        <form
          className="row"
          style={{ flex: 1, minWidth: 260, gap: 6 }}
          onSubmit={(e) => {
            e.preventDefault();
            void loadBackups();
          }}
        >
          <input
            id="ops-repo-path"
            name="repo_path"
            aria-label="Backup repository path"
            className="mono"
            style={{ flex: 1, maxWidth: 420 }}
            placeholder="/tmp/burnish-backups"
            value={repoPath}
            onChange={(e) => setRepoPath(e.target.value)}
          />
          <button type="submit" className="btn btn-sm" disabled={loadingList}>
            <FolderOpen size={12} /> {loadingList ? 'Loading…' : 'Load'}
          </button>
        </form>

        <div className="row" style={{ gap: 8 }}>
          <button
            type="button"
            className="btn btn-sm"
            disabled={verifyingId !== null || !repoPath.trim()}
            onClick={() => void verifyBackup()}
          >
            <ShieldCheck size={12} /> {verifyingId === '__latest__' ? 'Verifying…' : 'Verify Latest'}
          </button>
          <button
            type="button"
            className="btn btn-primary btn-sm"
            disabled={!repoPath.trim()}
            onClick={() => openCreateDrawer()}
          >
            <Plus size={12} /> New Backup
          </button>
        </div>
      </div>

      {!backupList ? (
        <div className="empty-state">
          <strong>Load a repository or create a snapshot</strong>
        </div>
      ) : snapshots.length === 0 ? (
        <div className="empty-state">
          <strong>No snapshots in {backupList.repo_path}</strong>
        </div>
      ) : (
        <div className="table-wrap">
          <table className="data-table spacious-table">
            <thead>
              <tr>
                <th>Snapshot</th>
                <th>Mode</th>
                <th>Created</th>
                <th>Collections</th>
                <th>Size</th>
                <th style={{ textAlign: 'right' }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {snapshots.map((b) => {
                const v = verifiedMap[b.backup_id];
                return (
                  <tr key={b.backup_id}>
                    <td>
                      <div className="row" style={{ gap: 6 }}>
                        <span className="mono" title={b.backup_id} style={{ fontWeight: 600 }}>
                          {b.backup_id.slice(0, 12)}
                        </span>
                        {b.encrypted && <span className="badge badge-blue"><Lock size={10} /> ENC</span>}
                        {v && (
                          <span className={`badge ${v.valid ? 'badge-green' : 'badge-red'}`}>
                            {v.valid ? <CheckCircle2 size={10} /> : <AlertTriangle size={10} />} {v.valid ? 'Verified' : 'Corrupt'}
                          </span>
                        )}
                      </div>
                    </td>
                    <td>
                      {b.parent_backup_id ? (
                        <span className="badge badge-yellow" title={`Parent: ${b.parent_backup_id}`}>Incremental</span>
                      ) : (
                        <span className="badge badge-green">Full</span>
                      )}
                    </td>
                    <td className="muted nowrap tabular">{formatTimestampNs(b.created_unix_ns)}</td>
                    <td>
                      <div className="row" style={{ gap: 4, flexWrap: 'wrap' }}>
                        {b.kinds.length === 0 ? <span className="muted">—</span> : b.kinds.map((k) => <span key={k} className="badge mono">{k}</span>)}
                      </div>
                    </td>
                    <td className="mono tabular nowrap">
                      {formatBytes(b.total_bytes)} <span className="muted">(+{formatBytes(b.new_bytes)})</span>
                    </td>
                    <td style={{ textAlign: 'right' }}>
                      <div className="row" style={{ justifyContent: 'flex-end', gap: 6 }}>
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={verifyingId === b.backup_id}
                          onClick={() => void verifyBackup(b.backup_id, backupList.repo_path)}
                        >
                          <ShieldCheck size={12} /> {verifyingId === b.backup_id ? '…' : 'Verify'}
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => openCreateDrawer(b.backup_id, backupList.repo_path)}
                        >
                          <GitCommitHorizontal size={12} /> Inc
                        </button>
                        <button
                          type="button"
                          className="btn btn-danger btn-sm"
                          onClick={() => openRestoreDrawer(b, backupList.repo_path)}
                        >
                          <RotateCcw size={12} /> Restore
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {/* Create Snapshot Drawer */}
      <Drawer
        open={createOpen}
        width={480}
        title="New Backup"
        onClose={() => {
          if (!creating) setCreateOpen(false);
        }}
        footer={
          <>
            <button type="button" className="btn" disabled={creating} onClick={() => setCreateOpen(false)}>Cancel</button>
            <button type="button" className="btn btn-primary" disabled={creating} onClick={() => void submitCreateBackup()}>
              <HardDriveDownload size={13} /> {creating ? 'Creating…' : 'Create Backup'}
            </button>
          </>
        }
      >
        {createErr && <div className="alert alert-error">{createErr}</div>}

        <div className="field">
          <div className="field-label">Repository</div>
          <div className="code-box" style={{ padding: '8px 10px' }}>{createRepoPath || '(unset)'}</div>
        </div>

        <div className="field">
          <div className="field-label">Mode</div>
          <div className="segmented">
            <button type="button" className={createMode === 'full' ? 'active' : ''} onClick={() => setCreateMode('full')}>
              Full
            </button>
            <button type="button" className={createMode === 'incremental' ? 'active' : ''} onClick={() => setCreateMode('incremental')}>
              Incremental
            </button>
          </div>
        </div>

        {createMode === 'incremental' && (
          <div className="field">
            <label htmlFor="ops-create-parent">Parent Snapshot</label>
            {backupList?.repo_path === createRepoPath && snapshots.length > 0 ? (
              <select id="ops-create-parent" name="parent_backup_id" className="mono" value={parentId} onChange={(e) => setParentId(e.target.value)}>
                <option value="">-- Select parent --</option>
                {snapshots.map((b) => (
                  <option key={b.backup_id} value={b.backup_id}>
                    {b.backup_id.slice(0, 12)} · {formatTimestampNs(b.created_unix_ns)}
                  </option>
                ))}
              </select>
            ) : (
              <input id="ops-create-parent" name="parent_backup_id" className="mono" placeholder="32-char hex ID" value={parentId} onChange={(e) => setParentId(e.target.value)} />
            )}
          </div>
        )}
      </Drawer>

      {/* Safe Restore Drawer */}
      <Drawer
        open={restoreTarget !== null}
        width={500}
        title="Restore Snapshot"
        onClose={() => {
          if (!restoring) setRestoreTarget(null);
        }}
        footer={
          <>
            <button type="button" className="btn" disabled={restoring} onClick={() => setRestoreTarget(null)}>Cancel</button>
            <button
              type="button"
              className="btn btn-danger"
              disabled={restoring || confirmText.trim().toUpperCase() !== 'RESTORE'}
              onClick={() => void submitRestore()}
            >
              <RotateCcw size={13} /> {restoring ? 'Restoring…' : 'Restore'}
            </button>
          </>
        }
      >
        {restoreTarget && (
          <>
            {restoreErr && <div className="alert alert-error">{restoreErr}</div>}

            <div className="alert alert-warn" style={{ alignItems: 'flex-start' }}>
              <AlertTriangle size={15} style={{ flexShrink: 0, marginTop: 1 }} />
              <span>Replaces live collections with snapshot <code className="mono">{restoreTarget.backup_id.slice(0, 12)}</code>.</span>
            </div>

            {restoreTarget.kinds.length > 0 && (
              <div className="field">
                <div className="field-label">Scope</div>
                <div className="segmented" style={{ marginBottom: 10 }}>
                  <button type="button" className={restoreScope === 'all' ? 'active' : ''} onClick={() => setRestoreScope('all')}>
                    All ({restoreTarget.kinds.length})
                  </button>
                  <button type="button" className={restoreScope === 'selected' ? 'active' : ''} onClick={() => setRestoreScope('selected')}>
                    Selected
                  </button>
                </div>

                {restoreScope === 'selected' && (
                  <div className="row" style={{ flexWrap: 'wrap', gap: 6 }}>
                    {restoreTarget.kinds.map((k) => {
                      const active = selectedKinds.includes(k);
                      return (
                        <button
                          key={k}
                          type="button"
                          aria-pressed={active}
                          className={`flag-toggle ${active ? 'on' : ''}`}
                          onClick={() => setSelectedKinds((prev) => (prev.includes(k) ? prev.filter((x) => x !== k) : [...prev, k]))}
                        >
                          {active && <Check size={11} />}
                          <span className="mono">{k}</span>
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>
            )}

            <div className="field">
              <label htmlFor="ops-restore-confirm">Type <code>RESTORE</code> to confirm</label>
              <input id="ops-restore-confirm" name="restore_confirm" className="mono" placeholder="RESTORE" value={confirmText} onChange={(e) => setConfirmText(e.target.value)} />
            </div>
          </>
        )}
      </Drawer>
    </div>
  );
};
