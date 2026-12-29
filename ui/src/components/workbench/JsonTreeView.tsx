import React, { useState } from 'react';
import { ChevronDown, ChevronRight } from 'lucide-react';

interface JsonTreeViewProps {
  data: unknown;
  defaultExpandDepth?: number;
}

function isDenseVector(value: unknown): value is number[] {
  return (
    Array.isArray(value) &&
    value.length >= 4 &&
    value.every((n) => typeof n === 'number' && Number.isFinite(n))
  );
}

interface TreeNodeProps {
  name?: string;
  value: unknown;
  depth: number;
  defaultExpandDepth: number;
  isLast: boolean;
}

const DenseVectorNode: React.FC<{ keyPrefix: React.ReactNode; value: number[]; comma: string }> = ({
  keyPrefix,
  value,
  comma,
}) => {
  const [expanded, setExpanded] = useState(false);
  if (!expanded) {
    const preview = value.slice(0, 3).map((n) => Number(n.toFixed(3))).join(', ');
    return (
      <div className="jtree-line">
        {keyPrefix}
        <button
          type="button"
          className="jtree-fold-btn"
          aria-expanded={false}
          onClick={() => setExpanded(true)}
          title="Expand vector values"
        >
          <ChevronRight size={11} />
          <span className="vec-chip">
            [{value.length}-dim: {preview}{value.length > 3 ? ', …' : ''}]
          </span>
        </button>
        <span className="jtok-punct">{comma}</span>
      </div>
    );
  }
  return (
    <div className="jtree-line">
      {keyPrefix}
      <button type="button" className="jtree-fold-btn" aria-expanded={true} onClick={() => setExpanded(false)}>
        <ChevronDown size={11} />
        <span className="jtok-punct">[</span>
        <span className="jtok-number">{value.join(', ')}</span>
        <span className="jtok-punct">]{comma}</span>
      </button>
    </div>
  );
};

const TreeNode: React.FC<TreeNodeProps> = ({ name, value, depth, defaultExpandDepth, isLast }) => {
  const comma = isLast ? '' : ',';
  const keyPrefix = name !== undefined ? (
    <>
      <span className="jtok-key">&quot;{name}&quot;</span>
      <span className="jtok-punct">: </span>
    </>
  ) : null;

  // Compact dense float vector representation
  if (isDenseVector(value)) {
    return <DenseVectorNode keyPrefix={keyPrefix} value={value} comma={comma} />;
  }

  // Primitive values
  if (value === null || typeof value !== 'object') {
    let valEl: React.ReactNode;
    if (value === null) {
      valEl = <span className="jtok-bool">null</span>;
    } else if (typeof value === 'string') {
      valEl = <span className="jtok-string">&quot;{value}&quot;</span>;
    } else if (typeof value === 'number' || typeof value === 'bigint') {
      valEl = <span className="jtok-number">{String(value)}</span>;
    } else if (typeof value === 'boolean') {
      valEl = <span className="jtok-bool">{String(value)}</span>;
    } else {
      valEl = <span>{String(value)}</span>;
    }
    return (
      <div className="jtree-line">
        {keyPrefix}
        {valEl}
        <span className="jtok-punct">{comma}</span>
      </div>
    );
  }

  const isArr = Array.isArray(value);
  const entries: Array<[string | undefined, unknown]> = isArr
    ? value.map((v) => [undefined, v])
    : Object.entries(value as Record<string, unknown>);

  const openBrace = isArr ? '[' : '{';
  const closeBrace = isArr ? ']' : '}';

  if (entries.length === 0) {
    return (
      <div className="jtree-line">
        {keyPrefix}
        <span className="jtok-punct">{openBrace}{closeBrace}{comma}</span>
      </div>
    );
  }

  return (
    <CollapsibleBranch
      name={name}
      entries={entries}
      openBrace={openBrace}
      closeBrace={closeBrace}
      comma={comma}
      isArr={isArr}
      depth={depth}
      defaultExpandDepth={defaultExpandDepth}
    />
  );
};

interface BranchProps {
  name?: string;
  entries: Array<[string | undefined, unknown]>;
  openBrace: string;
  closeBrace: string;
  comma: string;
  isArr: boolean;
  depth: number;
  defaultExpandDepth: number;
}

const CollapsibleBranch: React.FC<BranchProps> = ({
  name,
  entries,
  openBrace,
  closeBrace,
  comma,
  isArr,
  depth,
  defaultExpandDepth,
}) => {
  const [open, setOpen] = useState(depth < defaultExpandDepth);

  return (
    <div>
      <div className="jtree-line">
        <button
          type="button"
          className="jtree-fold-btn"
          aria-expanded={open}
          onClick={() => setOpen((o) => !o)}
        >
          {open ? <ChevronDown size={11} /> : <ChevronRight size={11} />}
          {name !== undefined && (
            <>
              <span className="jtok-key">&quot;{name}&quot;</span>
              <span className="jtok-punct">: </span>
            </>
          )}
          <span className="jtok-punct">{openBrace}</span>
          {!open && (
            <>
              <span className="jtree-summary">
                {entries.length} {isArr ? (entries.length === 1 ? 'item' : 'items') : (entries.length === 1 ? 'key' : 'keys')}
              </span>
              <span className="jtok-punct">{closeBrace}{comma}</span>
            </>
          )}
        </button>
      </div>
      {open && (
        <>
          <div className="jtree-children">
            {entries.map(([k, v], idx) => (
              <TreeNode
                key={k ?? idx}
                name={k}
                value={v}
                depth={depth + 1}
                defaultExpandDepth={defaultExpandDepth}
                isLast={idx === entries.length - 1}
              />
            ))}
          </div>
          <div className="jtree-line">
            <span className="jtok-punct">{closeBrace}{comma}</span>
          </div>
        </>
      )}
    </div>
  );
};

export const JsonTreeView: React.FC<JsonTreeViewProps> = ({ data, defaultExpandDepth = 2 }) => {
  return (
    <div className="jtree-root mono">
      <TreeNode value={data} depth={0} defaultExpandDepth={defaultExpandDepth} isLast />
    </div>
  );
};
