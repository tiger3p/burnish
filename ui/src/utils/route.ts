export type PageId = 'overview' | 'graph' | 'console' | 'collection' | 'operations' | 'access';

export interface AppRoute {
  page: PageId;
  kind?: string;
  tab?: string;
}

function safeDecode(segment: string): string {
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment;
  }
}

export function parseHashRoute(hash: string): AppRoute {
  const cleaned = hash.replace(/^#\/?/, '').trim();
  if (!cleaned) return { page: 'overview' };
  const [pathPart, queryPart] = cleaned.split('?');
  const segs = pathPart.split('/').filter(Boolean);
  const head = (segs[0] || '').toLowerCase();
  const params = new URLSearchParams(queryPart ?? '');
  const qKind = params.get('kind') || undefined;
  const qTab = params.get('tab') || undefined;

  if (head === 'overview' || head === 'cluster') return { page: 'overview' };
  if (head === 'graph') return { page: 'graph', kind: qKind };
  if (head === 'console') return { page: 'console', kind: qKind, tab: qTab };
  if (head === 'collection') {
    const pathKind = segs[1] ? safeDecode(segs[1]) : qKind;
    return { page: 'collection', kind: pathKind, tab: qTab };
  }
  if (head === 'collections') {
    if (qTab === 'erd') return { page: 'graph', kind: qKind };
    return { page: 'collection', kind: qKind, tab: qTab === 'analyzer' ? 'analyzer' : 'schema' };
  }
  if (head === 'workbench') {
    if (qTab === 'console') return { page: 'console', kind: qKind };
    return { page: 'collection', kind: qKind, tab: 'documents' };
  }
  if (head === 'operations') {
    const mappedTab = qTab === 'topology' ? 'shards' : qTab;
    return { page: 'operations', tab: mappedTab };
  }
  if (head === 'access' || head === 'security') {
    return { page: 'access', tab: qTab };
  }
  return { page: 'overview' };
}

export function formatHashRoute(route: AppRoute): string {
  const params = new URLSearchParams();
  if (route.page === 'collection' && route.kind) {
    if (route.tab) params.set('tab', route.tab);
    const qs = params.toString();
    return `#/collection/${encodeURIComponent(route.kind)}${qs ? `?${qs}` : ''}`;
  }
  if (route.kind) params.set('kind', route.kind);
  if (route.tab) params.set('tab', route.tab);
  const qs = params.toString();
  return `#/${route.page}${qs ? `?${qs}` : ''}`;
}

export function writeHashRoute(route: AppRoute, replace = false): void {
  const nextHash = formatHashRoute(route);
  if (window.location.hash === nextHash) return;
  if (replace) {
    window.history.replaceState(null, '', nextHash);
  } else {
    window.location.hash = nextHash;
  }
}
