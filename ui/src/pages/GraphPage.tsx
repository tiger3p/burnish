import React, { useCallback, useEffect, useState } from 'react';
import { Plus, RefreshCw, X } from 'lucide-react';
import { ApiError, apiRequest } from '../api/client';
import type { CollectionInfo } from '../api/types';
import { useAuth } from '../auth/AuthContext';
import { RelationGraph } from '../components/RelationGraph';
import { SchemaEditorDrawer } from '../components/SchemaEditorDrawer';

interface GraphPageProps {
  initialKind?: string | null;
  onCollectionsChanged?: (cols: CollectionInfo[]) => void;
  onOpenDocuments?: (kind: string) => void;
  onOpenSchema?: (kind: string) => void;
  onRunJoin?: (sourceKind: string, refField: string, targetKind: string) => void;
}

export const GraphPage: React.FC<GraphPageProps> = ({
  initialKind,
  onCollectionsChanged,
  onOpenDocuments,
  onOpenSchema,
  onRunJoin,
}) => {
  const { hasClusterPerm, hasKindAction } = useAuth();
  const canManage = hasClusterPerm('schema.manage');
  const canReadKind = useCallback((kind: string) => hasKindAction(kind, 'read'), [hasKindAction]);

  const [collections, setCollections] = useState<CollectionInfo[]>([]);
  const [selectedKind, setSelectedKind] = useState<string | null>(initialKind ?? null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [drawerOpen, setDrawerOpen] = useState(false);
  const [drawerMode, setDrawerMode] = useState<'create' | 'edit'>('create');
  const [drawerPrefill, setDrawerPrefill] = useState<string | undefined>(undefined);
  const [editCol, setEditCol] = useState<CollectionInfo | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setError(null);
      const res = await apiRequest<{ collections: CollectionInfo[] }>('GET', '/v1/collections');
      setCollections(res.collections);
      onCollectionsChanged?.(res.collections);
    } catch (err) {
      setError(err instanceof ApiError ? `${err.code}${err.detail ? `: ${err.detail}` : ''}` : 'Failed to load schema graph');
    } finally {
      setLoading(false);
    }
  }, [onCollectionsChanged]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (initialKind) setSelectedKind(initialKind);
  }, [initialKind]);

  return (
    <div className="graph-page-canvas">
      <div className="page-header">
        <h1>Schema Graph</h1>
        <div className="row" style={{ gap: 8 }}>
          <button type="button" className="btn btn-sm" onClick={() => void load()} disabled={loading}>
            <RefreshCw size={12} /> Refresh
          </button>
          {canManage && (
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={() => {
                setDrawerMode('create');
                setEditCol(null);
                setDrawerPrefill(undefined);
                setDrawerOpen(true);
              }}
            >
              <Plus size={13} /> New Collection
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

      <RelationGraph
        collections={collections}
        selectedKind={selectedKind}
        canManage={canManage}
        onSelect={setSelectedKind}
        onEditCollection={(col) => {
          setDrawerMode('edit');
          setEditCol(col);
          setDrawerPrefill(undefined);
          setDrawerOpen(true);
        }}
        onCreateCollection={(prefill) => {
          setDrawerMode('create');
          setEditCol(null);
          setDrawerPrefill(prefill);
          setDrawerOpen(true);
        }}
        onOpenDocuments={onOpenDocuments}
        onOpenSchema={onOpenSchema}
        onRunJoin={onRunJoin}
        canReadKind={canReadKind}
      />

      <SchemaEditorDrawer
        open={drawerOpen}
        mode={drawerMode}
        collection={editCol}
        prefillKind={drawerPrefill}
        existingKinds={collections.map((c) => c.kind)}
        onClose={() => setDrawerOpen(false)}
        onSaved={(savedKind) => {
          setSelectedKind(savedKind);
          void load();
        }}
      />
    </div>
  );
};
