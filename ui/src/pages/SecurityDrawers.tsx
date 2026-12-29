import type React from 'react';
import { Plus, Trash2 } from 'lucide-react';
import { CLUSTER_PERMS, KIND_ACTIONS, type KindRule, type RoleView } from '../api/types';
import { Drawer } from '../components/Drawer';

function toggleItem(arr: string[], item: string): string[] {
  return arr.includes(item) ? arr.filter((x) => x !== item) : [...arr, item];
}

const PermissionToggleGrid: React.FC<{
  label: string;
  selected: string[];
  onChange: (next: string[]) => void;
}> = ({ label, selected, onChange }) => (
  <div className="field">
    <div className="field-label">{label}</div>
    <div className="row" style={{ gap: 6 }}>
      {CLUSTER_PERMS.map((p) => (
        <button
          key={p}
          type="button"
          className={`flag-toggle mono ${selected.includes(p) ? 'on' : ''}`}
          onClick={() => onChange(toggleItem(selected, p))}
        >
          {p}
        </button>
      ))}
    </div>
  </div>
);

const KindRulesEditor: React.FC<{
  label: string;
  idPrefix: string;
  ariaLabel: string;
  placeholder: string;
  removeLabel: string;
  rules: KindRule[];
  onChange: (next: KindRule[]) => void;
}> = ({ label, idPrefix, ariaLabel, placeholder, removeLabel, rules, onChange }) => (
  <div className="field">
    <div className="row" style={{ justifyContent: 'space-between' }}>
      <div className="field-label">{label}</div>
      <button
        type="button"
        className="btn btn-sm"
        onClick={() => onChange([...rules, { pattern: '', actions: ['read'] }])}
      >
        <Plus size={12} /> Add Rule
      </button>
    </div>
    {rules.map((rule, idx) => (
      <div
        className="builder-row"
        key={idx}
        style={{ gridTemplateColumns: '1fr auto auto', alignItems: 'center' }}
      >
        <input
          id={`${idPrefix}-${idx}`}
          aria-label={ariaLabel}
          className="mono"
          placeholder={placeholder}
          value={rule.pattern}
          onChange={(e) =>
            onChange(rules.map((x, i) => (i === idx ? { ...x, pattern: e.target.value } : x)))
          }
        />
        <div className="row" style={{ gap: 4 }}>
          {KIND_ACTIONS.map((act) => (
            <button
              key={act}
              type="button"
              className={`flag-toggle ${rule.actions.includes(act) ? 'on' : ''}`}
              onClick={() =>
                onChange(
                  rules.map((x, i) =>
                    i === idx ? { ...x, actions: toggleItem(x.actions, act) } : x,
                  ),
                )
              }
            >
              {act}
            </button>
          ))}
        </div>
        <button
          type="button"
          className="btn btn-ghost btn-icon"
          aria-label={removeLabel}
          onClick={() => onChange(rules.filter((_, i) => i !== idx))}
        >
          <Trash2 size={13} />
        </button>
      </div>
    ))}
  </div>
);

export interface UserDrawerProps {
  open: boolean;
  drawerError: string | null;
  roles: RoleView[];
  uName: string;
  uPass: string;
  uRoles: string[];
  uEnabled: boolean;
  onChangeName: (v: string) => void;
  onChangePass: (v: string) => void;
  onChangeRoles: (v: string[]) => void;
  onChangeEnabled: (v: boolean) => void;
  onClose: () => void;
  onSave: (e?: React.FormEvent) => Promise<void>;
}

export const SecurityUserDrawer: React.FC<UserDrawerProps> = ({
  open,
  drawerError,
  roles,
  uName,
  uPass,
  uRoles,
  uEnabled,
  onChangeName,
  onChangePass,
  onChangeRoles,
  onChangeEnabled,
  onClose,
  onSave,
}) => (
  <Drawer
    open={open}
    width={480}
    title={uName ? `Save User — ${uName}` : 'Create User'}
    subtitle="Argon2id hashed credential replicated across all nodes via Meta-Raft."
    onClose={onClose}
    footer={
      <>
        <button type="button" className="btn" onClick={onClose}>
          Cancel
        </button>
        <button type="button" className="btn btn-primary" onClick={() => void onSave()}>
          Save User
        </button>
      </>
    }
  >
    {drawerError && <div className="alert alert-error">{drawerError}</div>}
    <form onSubmit={onSave}>
      <div className="field">
        <label htmlFor="sec-u-name">Username</label>
        <input
          id="sec-u-name"
          name="username"
          autoComplete="username"
          value={uName}
          onChange={(e) => onChangeName(e.target.value)}
          required
          placeholder="analyst"
        />
      </div>
      <div className="field">
        <label htmlFor="sec-u-pass">Password (leave blank to keep unchanged when editing)</label>
        <input
          id="sec-u-pass"
          name="password"
          type="password"
          autoComplete="new-password"
          value={uPass}
          onChange={(e) => onChangePass(e.target.value)}
        />
      </div>
      <div className="field">
        <div className="field-label">Roles</div>
        <div className="row" style={{ gap: 6 }}>
          {roles.map((r) => (
            <button
              key={r.name}
              type="button"
              className={`flag-toggle ${uRoles.includes(r.name) ? 'on' : ''}`}
              onClick={() => onChangeRoles(toggleItem(uRoles, r.name))}
            >
              {r.name}
            </button>
          ))}
        </div>
      </div>
      <label htmlFor="sec-u-enabled" className="row" style={{ cursor: 'pointer' }}>
        <input
          id="sec-u-enabled"
          name="enabled"
          type="checkbox"
          checked={uEnabled}
          onChange={(e) => onChangeEnabled(e.target.checked)}
        />
        <span>Account enabled</span>
      </label>
    </form>
  </Drawer>
);

export interface RoleDrawerProps {
  open: boolean;
  drawerError: string | null;
  rName: string;
  rDesc: string;
  rPerms: string[];
  rKinds: KindRule[];
  onChangeName: (v: string) => void;
  onChangeDesc: (v: string) => void;
  onChangePerms: (v: string[]) => void;
  onChangeKinds: (v: KindRule[]) => void;
  onClose: () => void;
  onSave: (e?: React.FormEvent) => Promise<void>;
}

export const SecurityRoleDrawer: React.FC<RoleDrawerProps> = ({
  open,
  drawerError,
  rName,
  rDesc,
  rPerms,
  rKinds,
  onChangeName,
  onChangeDesc,
  onChangePerms,
  onChangeKinds,
  onClose,
  onSave,
}) => (
  <Drawer
    open={open}
    width={560}
    title={rName ? `Edit Role — ${rName}` : 'Create Custom Role'}
    subtitle="Combines 7 cluster operational permissions with wildcard or exact collection kind rules."
    onClose={onClose}
    footer={
      <>
        <button type="button" className="btn" onClick={onClose}>
          Cancel
        </button>
        <button type="button" className="btn btn-primary" onClick={() => void onSave()}>
          Save Role
        </button>
      </>
    }
  >
    {drawerError && <div className="alert alert-error">{drawerError}</div>}
    <form onSubmit={onSave}>
      <div className="field">
        <label htmlFor="sec-r-name">Role Name</label>
        <input
          id="sec-r-name"
          name="role_name"
          value={rName}
          onChange={(e) => onChangeName(e.target.value)}
          required
          placeholder="logs_writer"
        />
      </div>
      <div className="field">
        <label htmlFor="sec-r-desc">Description</label>
        <input
          id="sec-r-desc"
          name="role_desc"
          value={rDesc}
          onChange={(e) => onChangeDesc(e.target.value)}
          placeholder="Read/write logs-* collections"
        />
      </div>
      <PermissionToggleGrid label="Cluster Permissions" selected={rPerms} onChange={onChangePerms} />
      <KindRulesEditor
        label="Collection Kind Rules"
        idPrefix="sec-rk"
        ariaLabel="Kind pattern"
        placeholder="logs-* or *"
        removeLabel="Remove rule"
        rules={rKinds}
        onChange={onChangeKinds}
      />
    </form>
  </Drawer>
);

export interface ApiKeyDrawerProps {
  open: boolean;
  drawerError: string | null;
  kName: string;
  kTtlHours: number;
  kPerms: string[];
  kKinds: KindRule[];
  onChangeName: (v: string) => void;
  onChangeTtlHours: (v: number) => void;
  onChangePerms: (v: string[]) => void;
  onChangeKinds: (v: KindRule[]) => void;
  onClose: () => void;
  onCreate: (e?: React.FormEvent) => Promise<void>;
}

export const SecurityApiKeyDrawer: React.FC<ApiKeyDrawerProps> = ({
  open,
  drawerError,
  kName,
  kTtlHours,
  kPerms,
  kKinds,
  onChangeName,
  onChangeTtlHours,
  onChangePerms,
  onChangeKinds,
  onClose,
  onCreate,
}) => (
  <Drawer
    open={open}
    width={560}
    title="Mint Scoped API Key"
    subtitle="Permissions must be a strict subset of your own; secret is shown once on creation."
    onClose={onClose}
    footer={
      <>
        <button type="button" className="btn" onClick={onClose}>
          Cancel
        </button>
        <button type="button" className="btn btn-primary" onClick={() => void onCreate()}>
          Create API Key
        </button>
      </>
    }
  >
    {drawerError && <div className="alert alert-error">{drawerError}</div>}
    <form onSubmit={onCreate}>
      <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: 10 }}>
        <div className="field">
          <label htmlFor="sec-k-name">Key Name</label>
          <input
            id="sec-k-name"
            name="key_name"
            value={kName}
            onChange={(e) => onChangeName(e.target.value)}
            required
            placeholder="ci-search-reader"
          />
        </div>
        <div className="field">
          <label htmlFor="sec-k-ttl">TTL (hours, 0 = none)</label>
          <input
            id="sec-k-ttl"
            name="key_ttl"
            type="number"
            min={0}
            value={kTtlHours}
            onChange={(e) => onChangeTtlHours(Number(e.target.value))}
          />
        </div>
      </div>
      <PermissionToggleGrid
        label="Cluster Permissions (subset of yours)"
        selected={kPerms}
        onChange={onChangePerms}
      />
      <KindRulesEditor
        label="Collection Kind Rules (subset of yours)"
        idPrefix="sec-kk"
        ariaLabel="API key kind pattern"
        placeholder="article or logs-*"
        removeLabel="Remove key rule"
        rules={kKinds}
        onChange={onChangeKinds}
      />
    </form>
  </Drawer>
);
