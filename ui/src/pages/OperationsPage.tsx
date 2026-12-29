import React, { useCallback, useEffect, useState } from 'react';
import { HardDriveDownload, Network, Activity, X } from 'lucide-react';
import { ApiError, apiRequest } from '../api/client';
import type { ClusterOverview, JobEntry } from '../api/types';
import { useAuth } from '../auth/AuthContext';
import { BackupsTab } from '../components/operations/BackupsTab';
import { JobsTab } from '../components/operations/JobsTab';
import { TopologyTab } from '../components/operations/TopologyTab';
import { useToast } from '../components/ToastContext';

type OpsTab = 'jobs' | 'backups' | 'shards';

interface OperationsPageProps {
  initialTab?: string;
  onTabChange?: (tab: OpsTab) => void;
}

export const OperationsPage: React.FC<OperationsPageProps> = ({ initialTab, onTabChange }) => {
  const { hasClusterPerm, hasAnyKindAction } = useAuth();
  const toast = useToast();
  const canMonitor = hasClusterPerm('cluster.monitor');
  const canTopology = hasClusterPerm('cluster.topology');
  const canBackup = hasClusterPerm('cluster.backup');
  const canCancelSchema = hasClusterPerm('schema.manage');
  const canCancelByQuery = hasAnyKindAction('by_query');

  const resolveTab = (t?: string): OpsTab => {
    if (t === 'jobs' && canMonitor) return 'jobs';
    if (t === 'backups' && canBackup) return 'backups';
    if ((t === 'shards' || t === 'topology') && canTopology) return 'shards';
    return canMonitor ? 'jobs' : canBackup ? 'backups' : 'shards';
  };

  const [tab, setTab] = useState<OpsTab>(resolveTab(initialTab));
  const [jobs, setJobs] = useState<JobEntry[]>([]);
  const [loadingJobs, setLoadingJobs] = useState(false);
  const [autoRefreshJobs, setAutoRefreshJobs] = useState(false);
  const [cluster, setCluster] = useState<ClusterOverview | null>(null);
  const [loadingCluster, setLoadingCluster] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadJobs = useCallback(async () => {
    if (!canMonitor) return;
    setLoadingJobs(true);
    try {
      const res = await apiRequest<{ jobs: JobEntry[] }>('GET', '/v1/admin/jobs');
      setJobs(res.jobs);
    } catch (err) {
      setError(err instanceof ApiError ? `${err.code}${err.detail ? `: ${err.detail}` : ''}` : 'Failed to load jobs');
    } finally {
      setLoadingJobs(false);
    }
  }, [canMonitor]);

  const loadCluster = useCallback(async () => {
    if (!canMonitor || !canTopology) return;
    setLoadingCluster(true);
    try {
      const ov = await apiRequest<ClusterOverview>('GET', '/v1/admin/cluster', undefined, { lossless: true });
      setCluster(ov);
    } catch {
      // optional enrichment
    } finally {
      setLoadingCluster(false);
    }
  }, [canMonitor, canTopology]);

  useEffect(() => {
    void loadJobs();
    void loadCluster();
  }, [loadJobs, loadCluster]);

  useEffect(() => {
    if (!autoRefreshJobs || tab !== 'jobs' || !canMonitor) return;
    const id = setInterval(() => void loadJobs(), 5000);
    return () => clearInterval(id);
  }, [autoRefreshJobs, tab, canMonitor, loadJobs]);

  useEffect(() => {
    if (initialTab) setTab(resolveTab(initialTab));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialTab]);

  const switchTab = (next: OpsTab) => {
    setTab(next);
    onTabChange?.(next);
    setError(null);
    if (next === 'jobs' && canMonitor) void loadJobs();
    if (next === 'shards' && canMonitor && canTopology) void loadCluster();
  };

  const cancelJob = async (j: JobEntry) => {
    setError(null);
    try {
      if (j.type === 'by_query') await apiRequest('POST', `/v1/_by_query/${encodeURIComponent(j.id)}/_cancel`);
      else if (j.type === 'layout' || j.type === 'schema') await apiRequest('DELETE', `/v1/admin/${j.type}/${encodeURIComponent(j.id)}`);
      toast.success(`Cancelled ${j.id.slice(0, 12)}`);
      await loadJobs();
    } catch (err) {
      setError(err instanceof ApiError ? `${err.code}${err.detail ? `: ${err.detail}` : ''}` : 'Cancel failed');
    }
  };

  const runningCount = jobs.filter((j) => !j.terminal).length;

  return (
    <div>
      <div className="page-header">
        <h1>Operations</h1>
      </div>

      <div className="tabs">
        {canMonitor && (
          <button type="button" className={`tab ${tab === 'jobs' ? 'active' : ''}`} onClick={() => switchTab('jobs')}>
            <Activity size={13} /> Jobs <span className="tab-count">{runningCount > 0 ? `${runningCount}` : jobs.length}</span>
          </button>
        )}
        {canBackup && (
          <button type="button" className={`tab ${tab === 'backups' ? 'active' : ''}`} onClick={() => switchTab('backups')}>
            <HardDriveDownload size={13} /> Backups
          </button>
        )}
        {canTopology && (
          <button type="button" className={`tab ${tab === 'shards' ? 'active' : ''}`} onClick={() => switchTab('shards')}>
            <Network size={13} /> Shards &amp; Quorum
          </button>
        )}
      </div>

      {error && (
        <div className="alert alert-error">
          <span>{error}</span>
          <button type="button" className="alert-dismiss" onClick={() => setError(null)} aria-label="Dismiss"><X size={14} /></button>
        </div>
      )}

      {tab === 'jobs' && canMonitor && (
        <JobsTab
          jobs={jobs}
          loading={loadingJobs}
          autoRefresh={autoRefreshJobs}
          canCancelSchema={canCancelSchema}
          canCancelLayout={canTopology}
          canCancelByQuery={canCancelByQuery}
          onToggleAutoRefresh={setAutoRefreshJobs}
          onRefresh={() => void loadJobs()}
          onCancelJob={cancelJob}
        />
      )}

      {tab === 'backups' && canBackup && (
        <BackupsTab
          onSuccess={(msg) => { setError(null); toast.success(msg); }}
          onError={(msg) => { setError(msg); toast.error(msg); }}
          onJobsChanged={() => void loadJobs()}
        />
      )}

      {tab === 'shards' && canTopology && (
        <TopologyTab
          cluster={cluster}
          loadingCluster={loadingCluster}
          onRefreshCluster={() => void loadCluster()}
          onSuccess={(msg) => { setError(null); toast.success(msg); }}
          onError={(msg) => { setError(msg); toast.error(msg); }}
          onJobsChanged={() => void loadJobs()}
        />
      )}
    </div>
  );
};
