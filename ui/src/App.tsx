import React, { Suspense, useCallback, useEffect, useMemo, useState } from 'react';
import {
  LayoutDashboard,
  GitFork,
  TerminalSquare,
  Database,
  Sliders,
  ShieldCheck,
  Sun,
  Moon,
  Search,
  LogOut,
  UserCheck,
  Plus,
  Sparkles,
  X,
} from 'lucide-react';
import { apiRequest } from './api/client';
import type { ClusterOverview, CollectionInfo } from './api/types';
import { AuthProvider, useAuth } from './auth/AuthContext';
import { BurnishLockup } from './components/BrandLogo';
import { CommandPalette, type CommandAction } from './components/CommandPalette';
import { DemoLoaderDrawer } from './components/DemoLoaderDrawer';
import { Drawer } from './components/Drawer';
import { SchemaEditorDrawer } from './components/SchemaEditorDrawer';
import { ToastProvider } from './components/ToastContext';
import type { ExternalDslPayload } from './components/workbench/QueryConsole';
import { ClusterPage } from './pages/ClusterPage';
import { CollectionPage } from './pages/CollectionPage';
import { GraphPage } from './pages/GraphPage';
import { LoginPage } from './pages/LoginPage';
import { OperationsPage } from './pages/OperationsPage';
import { SecurityPage } from './pages/SecurityPage';
import { ThemeProvider, useTheme } from './theme/ThemeContext';
import { parseHashRoute, writeHashRoute, type AppRoute, type PageId } from './utils/route';

// Code-split CodeMirror 6 Console chunk so initial Overview / Documents load pays 0 extra bytes
const ConsolePage = React.lazy(() => import('./pages/ConsolePage'));

const ROUTE_TITLES: Record<PageId, string> = {
  overview: 'Overview',
  graph: 'Schema Graph',
  console: 'Console',
  collection: 'Collection',
  operations: 'Operations',
  access: 'Access',
};

function initialRouteFromLocation(): AppRoute {
  if (window.location.hash && window.location.hash.length > 1) {
    return parseHashRoute(window.location.hash);
  }
  const p = window.location.pathname;
  if (p.startsWith('/graph')) return { page: 'graph' };
  if (p.startsWith('/console')) return { page: 'console' };
  if (p.startsWith('/collections') || p.startsWith('/collection')) return { page: 'collection' };
  if (p.startsWith('/workbench')) return { page: 'collection', tab: 'documents' };
  if (p.startsWith('/operations')) return { page: 'operations' };
  if (p.startsWith('/access') || p.startsWith('/security')) return { page: 'access' };
  return { page: 'overview' };
}

const ConsoleShell: React.FC = () => {
  const { loading, principal, authMode, logout, hasClusterPerm, hasKindAction, hasAnyKindAction, canAccessData } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const [route, setRoute] = useState<AppRoute>(() => initialRouteFromLocation());
  const [cmdOpen, setCmdOpen] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);
  const [demoOpen, setDemoOpen] = useState(false);
  const [newColOpen, setNewColOpen] = useState(false);
  const [clusterSummary, setClusterSummary] = useState<ClusterOverview | null>(null);
  const [knownCollections, setKnownCollections] = useState<CollectionInfo[]>([]);
  const [collectionsLoaded, setCollectionsLoaded] = useState(false);
  const [colFilterOpen, setColFilterOpen] = useState(false);
  const [colFilter, setColFilter] = useState('');
  const [externalDsl, setExternalDsl] = useState<ExternalDslPayload | null>(null);
  const [serverVersion, setServerVersion] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    fetch('/healthz')
      .then((res) => res.json())
      .then((data: { version?: unknown }) => {
        if (!cancelled && typeof data.version === 'string' && data.version.length > 0) {
          setServerVersion(data.version);
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    const onHash = () => setRoute(parseHashRoute(window.location.hash));
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCmdOpen((o) => !o);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  const canManageSchema = hasClusterPerm('schema.manage');
  const canReadSchema = hasClusterPerm('schema.read');
  const canMonitor = hasClusterPerm('cluster.monitor');
  const canTopology = hasClusterPerm('cluster.topology');
  const canBackup = hasClusterPerm('cluster.backup');
  const canSecurity = hasClusterPerm('cluster.security');
  const canAudit = hasClusterPerm('audit.read');
  const isUserPrincipal = principal?.principal_type === 'user';
  const hasDataAccess = canAccessData();
  const canReadAnyData = hasAnyKindAction('read');
  const canListCollections = canReadSchema || canReadAnyData;
  const canLoadDemo =
    canManageSchema &&
    (canReadSchema ||
      (hasKindAction('demo_author', 'read') &&
        hasKindAction('demo_tag', 'read') &&
        hasKindAction('demo_article', 'read'))) &&
    hasKindAction('demo_author', 'write') &&
    hasKindAction('demo_tag', 'write') &&
    hasKindAction('demo_article', 'write');

  const refreshMeta = useCallback(() => {
    if (!principal) return;
    if (canMonitor) {
      apiRequest<ClusterOverview>('GET', '/v1/admin/cluster').then(setClusterSummary).catch(() => {});
    }
    if (canListCollections) {
      apiRequest<{ collections: CollectionInfo[] }>('GET', '/v1/collections')
        .then((res) => {
          setKnownCollections(res.collections);
          setCollectionsLoaded(true);
        })
        .catch(() => {
          setCollectionsLoaded(true);
        });
    } else {
      setCollectionsLoaded(true);
    }
  }, [principal, canMonitor, canListCollections]);

  // Hydrate metadata on login; wipe all state cleanly on logout / 401
  useEffect(() => {
    if (!principal) {
      setClusterSummary(null);
      setKnownCollections([]);
      setCollectionsLoaded(false);
      setExternalDsl(null);
      setProfileOpen(false);
      setCmdOpen(false);
      setDemoOpen(false);
      setNewColOpen(false);
      setColFilterOpen(false);
      setColFilter('');
      return;
    }
    refreshMeta();
  }, [principal, refreshMeta]);

  const workspaceNav = useMemo(
    () =>
      [
        { id: 'overview' as const, label: 'Overview', icon: <LayoutDashboard size={15} />, allowed: canMonitor },
        { id: 'graph' as const, label: 'Graph', icon: <GitFork size={15} />, allowed: canReadSchema },
        { id: 'console' as const, label: 'Console', icon: <TerminalSquare size={15} />, allowed: hasDataAccess || canMonitor },
      ].filter((item) => item.allowed),
    [canMonitor, canReadSchema, hasDataAccess],
  );

  const systemNav = useMemo(
    () =>
      [
        { id: 'operations' as const, label: 'Operations', icon: <Sliders size={15} />, allowed: canMonitor || canBackup || canTopology },
        { id: 'access' as const, label: 'Access', icon: <ShieldCheck size={15} />, allowed: canSecurity || canAudit || isUserPrincipal },
      ].filter((item) => item.allowed),
    [canMonitor, canBackup, canTopology, canSecurity, canAudit, isUserPrincipal],
  );

  const canUseCollections = canListCollections || canManageSchema;

  const allowedPages = useMemo<PageId[]>(() => {
    const list: PageId[] = [
      ...workspaceNav.map((n) => n.id),
      ...systemNav.map((n) => n.id),
    ];
    if (canUseCollections) list.push('collection');
    return list;
  }, [workspaceNav, systemNav, canUseCollections]);

  const effectivePage: PageId | null =
    allowedPages.includes(route.page) ? route.page : (allowedPages[0] ?? null);

  const activeKind = useMemo(() => {
    if (effectivePage !== 'collection') return route.kind ?? null;
    return route.kind ?? knownCollections[0]?.kind ?? null;
  }, [effectivePage, route.kind, knownCollections]);

  const navigate = useCallback((next: AppRoute, replace = false) => {
    setRoute(next);
    writeHashRoute(next, replace);
  }, []);

  const updateTabParam = useCallback(
    (tab: string) => {
      if (!effectivePage) return;
      setRoute((prev) => {
        const next: AppRoute =
          effectivePage === 'collection'
            ? { page: 'collection', kind: prev.kind ?? activeKind ?? undefined, tab }
            : { page: effectivePage, tab };
        writeHashRoute(next, true);
        return next;
      });
    },
    [effectivePage, activeKind],
  );

  // Cross-screen object-first pivots
  const openCollection = useCallback(
    (kind: string, tab?: 'documents' | 'schema' | 'analyzer') => {
      const targetTab = tab ?? (hasKindAction(kind, 'read') ? 'documents' : 'schema');
      navigate({ page: 'collection', kind, tab: targetTab });
    },
    [hasKindAction, navigate],
  );

  const openDslInConsole = useCallback(
    (kind: string, dsl: string, autoRun = false) => {
      setExternalDsl({ id: Date.now(), kind, dsl, autoRun });
      navigate({ page: 'console', kind });
    },
    [navigate],
  );

  const consumeExternalDsl = useCallback(() => setExternalDsl(null), []);

  const runJoinFromErd = useCallback(
    (sourceKind: string, refField: string, targetKind: string) => {
      const joinDsl = JSON.stringify(
        {
          kinds: [sourceKind],
          filter: {
            relation: {
              as: refField,
              field: refField,
              direction: 'outgoing',
              targets: [targetKind],
            },
          },
          include: {
            [refField]: {
              field: refField,
              direction: 'outgoing',
              targets: [targetKind],
              limit: 5,
              source: true,
            },
          },
          source: true,
          limit: 20,
        },
        null,
        2,
      );
      openDslInConsole(sourceKind, joinDsl, true);
    },
    [openDslInConsole],
  );

  const openShards = useCallback(() => {
    if (canTopology) navigate({ page: 'operations', tab: 'shards' });
  }, [canTopology, navigate]);

  const cmdActions = useMemo<CommandAction[]>(() => {
    const out: CommandAction[] = [
      ...workspaceNav.map((n) => ({
        id: `nav-${n.id}`,
        label: n.label,
        section: 'Workspace',
        run: () => navigate({ page: n.id }),
      })),
      ...systemNav.map((n) => ({
        id: `nav-${n.id}`,
        label: n.label,
        section: 'System',
        run: () => navigate({ page: n.id }),
      })),
    ];

    if (canManageSchema) {
      out.push({
        id: 'new-collection',
        label: 'New Collection',
        section: 'Actions',
        hint: 'Schema',
        run: () => setNewColOpen(true),
      });
    }
    if (canLoadDemo) {
      out.push({
        id: 'demo-loader',
        label: 'Load Demo Dataset (demo_article + demo_author + demo_tag)',
        section: 'Actions',
        hint: 'Sample data',
        run: () => setDemoOpen(true),
      });
    }

    for (const c of knownCollections) {
      const canReadKind = hasKindAction(c.kind, 'read');
      if (canReadKind) {
        out.push({
          id: `col-docs-${c.kind}`,
          label: `${c.kind} — Documents`,
          section: 'Collections',
          hint: `${c.total_docs.toLocaleString()} docs`,
          run: () => openCollection(c.kind, 'documents'),
        });
      }
      if (canReadSchema || canReadKind) {
        out.push({
          id: `col-schema-${c.kind}`,
          label: `${c.kind} — Schema`,
          section: 'Collections',
          hint: `${c.shards.length} shards`,
          run: () => openCollection(c.kind, 'schema'),
        });
      }
    }
    return out;
  }, [workspaceNav, systemNav, knownCollections, canManageSchema, canLoadDemo, canReadSchema, hasKindAction, navigate, openCollection]);

  if (loading) {
    return <div className="login-shell muted">Connecting to Burnish…</div>;
  }
  if (!principal) {
    return <LoginPage />;
  }

  const aliveNodes = clusterSummary?.nodes.filter((n) => n.alive).length ?? 0;
  const isFullHeightPage = effectivePage === 'console' || effectivePage === 'graph';

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="sidebar-brand">
          <BurnishLockup theme={theme} height={24} />
          {serverVersion && <span className="brand-tag">v{serverVersion}</span>}
        </div>

        <nav className="sidebar-nav" aria-label="Primary navigation">
          {workspaceNav.length > 0 && <div className="nav-group-label">Workspace</div>}
          {workspaceNav.map((item) => (
            <button
              key={item.id}
              type="button"
              className={`nav-item ${effectivePage === item.id ? 'active' : ''}`}
              onClick={() => navigate({ page: item.id })}
            >
              {item.icon}
              <span>{item.label}</span>
            </button>
          ))}

          {canUseCollections && (
            <>
              <div className="nav-group-head">
                <span className="nav-group-label">Collections</span>
                <div className="row" style={{ gap: 2 }}>
                  {knownCollections.length > 0 && (
                    <button
                      type="button"
                      className="sidebar-plus-btn"
                      title="Filter collections"
                      aria-label="Filter collections"
                      aria-pressed={colFilterOpen || colFilter.length > 0}
                      onClick={() => {
                        if (colFilterOpen) setColFilter('');
                        setColFilterOpen(!colFilterOpen);
                      }}
                    >
                      <Search size={12} />
                    </button>
                  )}
                  {canManageSchema && (
                    <button
                      type="button"
                      className="sidebar-plus-btn"
                      title="New collection"
                      aria-label="New collection"
                      onClick={() => setNewColOpen(true)}
                    >
                      <Plus size={13} />
                    </button>
                  )}
                </div>
              </div>

              {(colFilterOpen || knownCollections.length >= 8) && (
                <div className="sidebar-filter-wrap">
                  <input
                    id="sidebar-col-filter"
                    name="sidebar_col_filter"
                    aria-label="Filter sidebar collections"
                    placeholder="Filter collections…"
                    value={colFilter}
                    onChange={(e) => setColFilter(e.target.value)}
                    className="sidebar-filter-input"
                  />
                  {colFilter && (
                    <button
                      type="button"
                      className="sidebar-filter-clear"
                      aria-label="Clear filter"
                      onClick={() => setColFilter('')}
                    >
                      <X size={11} />
                    </button>
                  )}
                </div>
              )}

              {knownCollections
                .filter((c) => !colFilter.trim() || c.kind.toLowerCase().includes(colFilter.trim().toLowerCase()))
                .map((c) => {
                  const isActive = effectivePage === 'collection' && activeKind === c.kind;
                  return (
                    <button
                      key={c.kind}
                      type="button"
                      className={`nav-item ${isActive ? 'active' : ''}`}
                      onClick={() => openCollection(c.kind)}
                    >
                      <Database size={14} />
                      <span className="mono" style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {c.kind}
                      </span>
                      <span className="nav-col-count">{c.total_docs.toLocaleString()}</span>
                    </button>
                  );
                })}

              {collectionsLoaded && knownCollections.length > 0 && colFilter.trim() &&
                knownCollections.every((c) => !c.kind.toLowerCase().includes(colFilter.trim().toLowerCase())) && (
                  <div className="muted" style={{ fontSize: 11.5, padding: '6px 10px' }}>No matches</div>
                )}

              {collectionsLoaded && knownCollections.length === 0 && canLoadDemo && (
                <button type="button" className="nav-item" onClick={() => setDemoOpen(true)}>
                  <Sparkles size={14} />
                  <span>Load Demo</span>
                </button>
              )}
            </>
          )}

          {systemNav.length > 0 && (
            <div className="nav-group-label" style={{ paddingTop: 14 }}>System</div>
          )}
          {systemNav.map((item) => (
            <button
              key={item.id}
              type="button"
              className={`nav-item ${effectivePage === item.id ? 'active' : ''}`}
              onClick={() => navigate({ page: item.id })}
            >
              {item.icon}
              <span>{item.label}</span>
            </button>
          ))}
        </nav>

        <div className="sidebar-foot">
          <div className="user-row">
            <div className="user-avatar">{principal.principal.replace(/^user:/, '').slice(0, 2).toUpperCase()}</div>
            <div className="user-meta">
              <div className="user-name">{principal.principal}</div>
              <div className="user-role">{principal.roles.join(', ') || principal.principal_type}</div>
            </div>
            <button
              type="button"
              className="btn btn-ghost btn-icon"
              title="Inspect my permissions"
              aria-label="Inspect my permissions"
              onClick={() => setProfileOpen(true)}
            >
              <UserCheck size={14} />
            </button>
          </div>
          <button type="button" className="btn btn-sm" style={{ width: '100%' }} onClick={() => void logout()}>
            <LogOut size={12} /> Sign Out
          </button>
        </div>
      </aside>

      <div className="app-main">
        <header className="topbar">
          <div className="breadcrumb">
            <span>Burnish</span>
            {effectivePage === 'collection' && activeKind ? (
              <>
                <span>/</span>
                <strong className="mono">{activeKind}</strong>
              </>
            ) : effectivePage ? (
              <>
                <span>/</span>
                <strong>{ROUTE_TITLES[effectivePage]}</strong>
              </>
            ) : null}
          </div>

          <div className="topbar-right">
            {clusterSummary && canMonitor && (
              <button
                type="button"
                className="status-pill tabular"
                onClick={() => navigate({ page: 'overview' })}
                title="Open Overview"
              >
                <span className={`status-dot ${clusterSummary.status}`} />
                <span>{clusterSummary.status.toUpperCase()}</span>
                <span className="muted">· {aliveNodes}/{clusterSummary.nodes.length}</span>
              </button>
            )}

            <button type="button" className="cmd-trigger" onClick={() => setCmdOpen(true)}>
              <Search size={12} />
              <span>Jump</span>
              <span className="kbd">⌘K</span>
            </button>

            <button
              type="button"
              className="btn btn-ghost btn-icon"
              onClick={toggleTheme}
              title={theme === 'light' ? 'Switch to Dark Mode' : 'Switch to Light Mode'}
              aria-label="Toggle color theme"
            >
              {theme === 'light' ? <Moon size={15} /> : <Sun size={15} />}
            </button>
          </div>
        </header>

        <main className={`page-scroll ${isFullHeightPage ? 'page-scroll-flush' : ''}`}>
          {effectivePage === null && (
            <div className="panel">
              <div className="empty-state">
                <strong>No console permissions assigned</strong>
                Contact a cluster administrator to grant permissions to <code>{principal.principal}</code>.
              </div>
            </div>
          )}

          {effectivePage === 'overview' && (
            <ClusterPage
              onOverview={setClusterSummary}
              onOpenCollection={canListCollections ? (k) => openCollection(k) : undefined}
              onOpenShards={canTopology ? openShards : undefined}
              onOpenDemoLoader={canLoadDemo ? () => setDemoOpen(true) : undefined}
              canManageSchema={canManageSchema}
            />
          )}

          {effectivePage === 'graph' && (
            <GraphPage
              initialKind={route.kind ?? null}
              onCollectionsChanged={setKnownCollections}
              onOpenDocuments={canReadAnyData ? (k) => openCollection(k, 'documents') : undefined}
              onOpenSchema={canReadSchema ? (k) => openCollection(k, 'schema') : undefined}
              onRunJoin={canReadAnyData ? runJoinFromErd : undefined}
            />
          )}

          {effectivePage === 'console' && (
            <Suspense fallback={<div className="panel"><div className="empty-state">Loading Console…</div></div>}>
              <ConsolePage
                collections={knownCollections}
                initialKind={route.kind ?? null}
                externalDsl={externalDsl}
                onConsumeExternalDsl={consumeExternalDsl}
              />
            </Suspense>
          )}

          {effectivePage === 'collection' && activeKind && (
            <CollectionPage
              key={activeKind}
              kind={activeKind}
              initialTab={route.tab}
              collections={knownCollections}
              loadingCollections={!collectionsLoaded}
              onTabChange={updateTabParam}
              onCollectionsChanged={refreshMeta}
              onDropped={() => {
                const remaining = knownCollections.filter((c) => c.kind !== activeKind);
                setKnownCollections(remaining);
                refreshMeta();
                if (remaining.length > 0) {
                  openCollection(remaining[0].kind);
                } else if (canMonitor) {
                  navigate({ page: 'overview' });
                } else if (canReadSchema) {
                  navigate({ page: 'graph' });
                }
              }}
              onShowDsl={(k, dsl) => openDslInConsole(k, dsl, false)}
              onRunJoin={hasKindAction(activeKind, 'read') ? runJoinFromErd : undefined}
            />
          )}

          {effectivePage === 'collection' && !activeKind && (
            <div className="panel">
              <div className="empty-state">
                {!collectionsLoaded ? (
                  <span className="muted">Loading collections…</span>
                ) : (
                  <>
                    <strong>No collections yet</strong>
                    {(canManageSchema || canLoadDemo) && (
                      <div className="row" style={{ justifyContent: 'center', gap: 8, marginTop: 12 }}>
                        {canManageSchema && (
                          <button type="button" className="btn btn-primary btn-sm" onClick={() => setNewColOpen(true)}>
                            <Plus size={12} /> New Collection
                          </button>
                        )}
                        {canLoadDemo && (
                          <button type="button" className="btn btn-sm" onClick={() => setDemoOpen(true)}>
                            <Sparkles size={12} /> Load Demo Dataset
                          </button>
                        )}
                      </div>
                    )}
                  </>
                )}
              </div>
            </div>
          )}

          {effectivePage === 'operations' && (
            <OperationsPage
              initialTab={route.tab}
              onTabChange={updateTabParam}
            />
          )}

          {effectivePage === 'access' && (
            <SecurityPage
              initialTab={route.tab}
              onTabChange={updateTabParam}
            />
          )}
        </main>
      </div>

      <CommandPalette open={cmdOpen} onClose={() => setCmdOpen(false)} actions={cmdActions} />

      <SchemaEditorDrawer
        open={newColOpen}
        mode="create"
        collection={null}
        existingKinds={knownCollections.map((c) => c.kind)}
        onClose={() => setNewColOpen(false)}
        onSaved={(savedKind) => {
          setNewColOpen(false);
          refreshMeta();
          if (canListCollections) openCollection(savedKind);
        }}
      />

      <DemoLoaderDrawer
        open={demoOpen}
        existingKinds={knownCollections.map((c) => c.kind)}
        onClose={() => setDemoOpen(false)}
        onMutated={refreshMeta}
        onLoaded={(focusKind) => {
          refreshMeta();
          openCollection(focusKind);
        }}
      />

      <Drawer
        open={profileOpen}
        width={440}
        title="Active Session & Permissions"
        subtitle={`${principal.principal} · ${authMode}`}
        onClose={() => setProfileOpen(false)}
      >
        <div className="field">
          <div className="field-label">Assigned Roles</div>
          <div className="row" style={{ gap: 6, flexWrap: 'wrap' }}>
            {principal.roles.length > 0 ? principal.roles.map((r) => <span key={r} className="badge badge-blue">{r}</span>) : <span className="muted">none</span>}
          </div>
        </div>
        <div className="field">
          <div className="field-label">Effective Cluster Permissions</div>
          <div className="row" style={{ gap: 6, flexWrap: 'wrap' }}>
            {principal.cluster_perms.length > 0 ? principal.cluster_perms.map((p) => <span key={p} className="chip">{p}</span>) : <span className="muted">none</span>}
          </div>
        </div>
        <div className="field">
          <div className="field-label">Collection Kind Rules</div>
          <div className="row" style={{ gap: 6, flexWrap: 'wrap' }}>
            {principal.kinds.length > 0
              ? principal.kinds.map((k, idx) => (
                  <span key={idx} className="badge badge-blue">{k.pattern}: {k.actions.join(', ')}</span>
                ))
              : <span className="muted">none</span>}
          </div>
        </div>
      </Drawer>
    </div>
  );
};

export const App: React.FC = () => (
  <ThemeProvider>
    <ToastProvider>
      <AuthProvider>
        <ConsoleShell />
      </AuthProvider>
    </ToastProvider>
  </ThemeProvider>
);
