export interface KindRule {
  pattern: string;
  actions: string[];
}

export interface PrincipalInfo {
  principal: string;
  principal_type: 'user' | 'api_key' | 'static' | 'oidc_group' | string;
  roles: string[];
  cluster_perms: string[];
  kinds: KindRule[];
  expires_at_ms?: number;
  csrf_token?: string;
}

export interface LoginResponse {
  authenticated: boolean;
  principal: PrincipalInfo;
  csrf_token: string;
}

export interface ClusterNodeStats {
  node_id: number;
  peer_addr?: string;
  endpoint: string;
  alive: boolean;
  ready: boolean;
  draining: boolean;
  meta_leader: number;
  meta_applied_index: number;
  cpu: { user_us: number; sys_us: number };
  rss_bytes: number;
  memory: {
    data_used: number;
    data_limit: number;
    control_used: number;
    control_limit: number;
    native_used: number;
    native_limit: number;
  };
  disk: {
    used_bytes: number;
    limit_bytes: number;
    stage: string;
  };
  latency: {
    search: { p50_ms: number; p95_ms: number; count: number };
    write: { p50_ms: number; p95_ms: number; count: number };
  };
  live_docs: number;
  mounted_shards: number;
  fenced_shards: number;
}

export interface ClusterShardStats {
  shard_id: number;
  kind: string;
  range_first?: number | bigint;
  range_last?: number | bigint;
  leader: number;
  voters: number[];
  live_docs: number;
  applied_index: number;
  fenced: boolean;
  frozen: boolean;
}

export interface ClusterOverview {
  status: 'green' | 'yellow' | 'red';
  domain: string;
  meta_leader: number;
  topology_epoch: number;
  nodes: ClusterNodeStats[];
  shards: ClusterShardStats[];
}

export interface CollectionField {
  name: string;
  type: string;
  analyzer?: string;
  indexed?: boolean;
  stored?: boolean;
  positions?: boolean;
  offsets?: boolean;
  fast?: boolean;
  filter_index?: boolean;
  multi_valued?: boolean;
  dimensions?: number;
  metric?: string;
  vector_kind?: string;
  [extra: string]: unknown;
}

export interface CollectionReference {
  name: string;
  target_kind: string | null;
}

export interface CollectionShard {
  shard_id: number;
  range_first?: number | bigint;
  range_last?: number | bigint;
  epoch?: number;
  leader_node: number;
  voters: number[];
  live_docs: number;
}

export interface CollectionInfo {
  kind: string;
  revision: number;
  fingerprint: string;
  default_ttl_ms: number;
  total_docs: number;
  schema: {
    kind?: string;
    fields?: CollectionField[];
    analyzers?: Array<{ name: string; [k: string]: unknown }>;
    references?: CollectionReference[];
    default_ttl_ms?: number;
    [k: string]: unknown;
  };
  shards: CollectionShard[];
}

export interface AnalyzeToken {
  text: string;
  position: number;
  position_length?: number;
  start_offset: number;
  end_offset: number;
}

export interface AnalyzeResult {
  analyzer: string;
  tokens: AnalyzeToken[];
}

export interface ExplainNode {
  matched?: boolean;
  relation: string;
  value: number;
  description: string;
  details?: ExplainNode[];
}

export interface HighlightPassage {
  start: number;
  end: number;
  matches: number;
  score: number;
  html: string;
}

export interface IncludedEntity {
  source?: {
    fields?: Record<string, unknown>;
    references?: Record<string, Array<{ kind: string; key: string }>>;
    [k: string]: unknown;
  };
  links?: Record<string, Array<{ kind: string; key: string }>>;
}

export interface AggregateBucket {
  key: unknown;
  doc_count: number;
  value_count?: number;
  aggs?: Record<string, AggregateResultItem>;
}

export interface AggregateResultItem {
  matched_docs?: number;
  missing_docs?: number;
  count?: number;
  min?: unknown;
  max?: unknown;
  sum?: number | null;
  avg?: number | null;
  value?: number | null;
  approximate?: boolean;
  buckets?: AggregateBucket[];
  [extra: string]: unknown;
}

export interface InnerHitItem {
  offset: number;
  row_index?: number;
  sort?: unknown[];
  source?: unknown;
}

export interface InnerHitGroup {
  total: number;
  hits: InnerHitItem[];
}

export interface SearchHit {
  kind: string;
  key: string | null;
  key_hex?: string;
  score: number;
  sort?: unknown[];
  values?: Record<string, unknown> | unknown[];
  collapse_key?: unknown;
  inner_hits?: Record<string, InnerHitGroup>;
  source?: {
    fields?: Record<string, unknown>;
    references?: Record<string, Array<{ kind: string; key: string }>>;
    [k: string]: unknown;
  };
  highlight?: Record<string, HighlightPassage[]>;
  explanation?: ExplainNode;
  links?: Record<string, Array<{ kind: string; key: string }>>;
}

export interface SearchResult {
  view: number;
  cut: number;
  count: number;
  total_relation?: string;
  hits: SearchHit[];
  aggs?: Record<string, AggregateResultItem>;
  aggregates?: AggregateResultItem[];
  suggestions?: Array<{ name: string; options: Array<{ text: string; score: number; doc_freq: number }> }>;
  window?: Record<string, number>;
  included?: Record<string, Record<string, IncludedEntity>>;
  page?: {
    cursor: string;
    sequence: number;
  };
}

export interface BulkItemResult {
  ordinal: number;
  status: string;
  version?: number;
  incarnation?: string;
  revision?: string;
  rejection?: string;
}

export interface BulkResult {
  handle?: { id: string; epoch: number };
  append_slots?: number;
  decision: string;
  phase: string;
  failure?: string;
  pages?: number;
  received: number;
  terminal: number;
  succeeded: number;
  pending_bytes?: number;
  chain?: string;
  last_version?: number;
  next?: number;
  complete: boolean;
  results?: BulkItemResult[];
}

export interface JobEntry {
  type: 'schema' | 'layout' | 'membership' | 'owner' | 'backup' | 'restore' | 'by_query';
  id: string;
  phase: string;
  decision: string;
  terminal: boolean;
  started: number;
  completed: number;
  detail: string;
}

export interface BackupEntry {
  backup_id: string;
  parent_backup_id: string | null;
  backup_ts: number;
  created_unix_ns: number;
  meta_epoch?: number;
  shards: number;
  total_blobs?: number;
  total_bytes: number;
  new_bytes: number;
  encrypted: boolean;
  kinds: string[];
}

export interface BackupListResult {
  repo_path: string;
  encrypted?: boolean;
  backups: BackupEntry[];
}

export interface UserView {
  username: string;
  enabled: boolean;
  principal_type?: string;
  roles: string[];
  created_at_ms: number;
  updated_at_ms: number;
}

export interface RoleView {
  name: string;
  builtin: boolean;
  description: string;
  cluster_perms: string[];
  kinds: KindRule[];
}

export interface ApiKeyView {
  id: string;
  name: string;
  owner: string;
  cluster_perms: string[];
  kinds: KindRule[];
  created_at_ms: number;
  expires_at_ms: number;
  revoked: boolean;
}

export interface LogListResult {
  stream: 'audit' | 'slow';
  count?: number;
  entries: Array<Record<string, unknown>>;
}

export const CLUSTER_PERMS = [
  'cluster.monitor',
  'schema.read',
  'schema.manage',
  'cluster.topology',
  'cluster.backup',
  'cluster.security',
  'audit.read',
] as const;

export const KIND_ACTIONS = ['read', 'write', 'delete', 'by_query'] as const;

export const BUILTIN_ANALYZERS: Array<{ value: string; label: string; desc: string }> = [
  { value: 'default', label: 'default (CJK 2-gram)', desc: 'Unicode word split + lowercase + CJK 2-character bigram (e.g. 한국어 → 한국, 국어)' },
  { value: 'simple', label: 'simple (Word / No Bigram)', desc: 'Unicode letters + lowercase, preserves whole Korean/CJK words without bigram split' },
  { value: 'whitespace', label: 'whitespace', desc: 'Splits strictly on whitespace without case folding' },
  { value: 'keyword', label: 'keyword (Exact)', desc: 'Emits the entire field value as a single exact token' },
  { value: 'english', label: 'english (Snowball)', desc: 'English tokenization, stop words, and Snowball stemming' },
  { value: 'german', label: 'german (Snowball)', desc: 'German Snowball stemming' },
  { value: 'french', label: 'french (Snowball)', desc: 'French Snowball stemming' },
  { value: 'spanish', label: 'spanish (Snowball)', desc: 'Spanish Snowball stemming' },
];

export const FIELD_TYPES = ['text', 'string', 'u64', 'i64', 'f64', 'boolean', 'vector'] as const;
