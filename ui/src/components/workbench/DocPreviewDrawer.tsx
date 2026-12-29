import React, { useEffect, useState } from 'react';
import { ArrowLeft, Link2, Pencil, Sparkles, Trash2 } from 'lucide-react';
import { ApiError, apiRequestText, extractRawJsonProperty, parseJsonLossless, stringifyJsonLossless } from '../../api/client';
import { Drawer } from '../Drawer';

export interface DocTarget {
  kind: string;
  key: string;
}

interface DocPreviewDrawerProps {
  target: DocTarget | null;
  onClose: () => void;
  canEditKind?: (kind: string) => boolean;
  canDeleteKind?: (kind: string) => boolean;
  onEdit?: (kind: string, key: string, source: Record<string, unknown>, rawSourceJson?: string) => void;
  onDelete?: (kind: string, key: string) => void;
  onFindSimilar?: (kind: string, key: string, field: string, vector: number[]) => void;
}

interface FetchedDoc {
  kind: string;
  key: string;
  fields: Record<string, unknown>;
  references: Record<string, Array<{ kind: string; key: string }>>;
  raw: Record<string, unknown>;
  rawSourceJson?: string;
}

function isNumericArray(v: unknown): v is number[] {
  return Array.isArray(v) && v.length >= 2 && v.every((x) => typeof x === 'number' && Number.isFinite(x));
}

export const DocPreviewDrawer: React.FC<DocPreviewDrawerProps> = ({
  target,
  onClose,
  canEditKind,
  canDeleteKind,
  onEdit,
  onDelete,
  onFindSimilar,
}) => {
  const [stack, setStack] = useState<DocTarget[]>([]);
  const [doc, setDoc] = useState<FetchedDoc | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showRaw, setShowRaw] = useState(false);

  useEffect(() => {
    if (target) {
      setStack([target]);
      setShowRaw(false);
    } else {
      setStack([]);
      setDoc(null);
      setError(null);
    }
  }, [target]);

  const current = stack[stack.length - 1] ?? null;

  useEffect(() => {
    if (!current) return;
    let cancelled = false;
    setLoading(true);
    setError(null);
    apiRequestText(
      'GET',
      `/v1/entities/${encodeURIComponent(current.kind)}/${encodeURIComponent(current.key)}?source=true&include_references=true`,
    )
      .then((rawText) => {
        if (cancelled) return;
        const res = (rawText.trim() ? parseJsonLossless(rawText) : {}) as Record<string, unknown>;
        const rawSourceJson = extractRawJsonProperty(rawText, '_source') ?? extractRawJsonProperty(rawText, 'document') ?? undefined;
        const body = (res._source ?? res.document ?? res) as Record<string, unknown>;
        const fields = (body.fields && typeof body.fields === 'object' ? body.fields : {}) as Record<string, unknown>;
        const references = (body.references && typeof body.references === 'object'
          ? body.references
          : {}) as Record<string, Array<{ kind: string; key: string }>>;
        setDoc({ kind: current.kind, key: current.key, fields, references, raw: body, rawSourceJson });
      })
      .catch((err) => {
        if (cancelled) return;
        setDoc(null);
        setError(err instanceof ApiError ? `${err.code}${err.detail ? `: ${err.detail}` : ''}` : 'Document not found');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [current]);

  const refEntries = doc ? Object.entries(doc.references) : [];
  const firstVectorEntry = doc
    ? Object.entries(doc.fields).find(([, v]) => isNumericArray(v))
    : undefined;

  return (
    <Drawer
      open={target !== null}
      width={520}
      title={current ? `${current.kind} / ${current.key}` : 'Document'}
      onClose={onClose}
      footer={
        <>
          {stack.length > 1 && (
            <button
              type="button"
              className="btn"
              style={{ marginRight: 'auto' }}
              onClick={() => setStack((prev) => (prev.length > 1 ? prev.slice(0, -1) : prev))}
            >
              <ArrowLeft size={13} /> Back
            </button>
          )}
          {doc && onDelete && (!canDeleteKind || canDeleteKind(doc.kind)) && (
            <button
              type="button"
              className="btn btn-danger"
              style={stack.length <= 1 ? { marginRight: 'auto' } : undefined}
              onClick={() => {
                onDelete(doc.kind, doc.key);
                onClose();
              }}
            >
              <Trash2 size={12} /> Delete
            </button>
          )}
          {doc && firstVectorEntry && onFindSimilar && (
            <button
              type="button"
              className="btn"
              onClick={() => {
                onFindSimilar(doc.kind, doc.key, firstVectorEntry[0], firstVectorEntry[1] as number[]);
                onClose();
              }}
            >
              <Sparkles size={12} /> Find Similar
            </button>
          )}
          {doc && onEdit && (!canEditKind || canEditKind(doc.kind)) && (
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => {
                onEdit(doc.kind, doc.key, doc.raw, doc.rawSourceJson);
                onClose();
              }}
            >
              <Pencil size={12} /> Edit
            </button>
          )}
        </>
      }
    >
      {stack.length > 1 && (
        <div className="row" style={{ flexWrap: 'wrap', gap: 4, marginBottom: 12, fontSize: 11.5 }}>
          {stack.map((hop, idx) => (
            <React.Fragment key={`${hop.kind}:${hop.key}:${idx}`}>
              {idx > 0 && <span className="muted">→</span>}
              <button
                type="button"
                className={`filter-pill ${idx === stack.length - 1 ? 'active' : ''}`}
                style={{ padding: '2px 7px', fontSize: 11 }}
                onClick={() => setStack(stack.slice(0, idx + 1))}
              >
                <span className="mono">{hop.kind}/{hop.key}</span>
              </button>
            </React.Fragment>
          ))}
        </div>
      )}

      {loading && <div className="empty-state">Loading…</div>}
      {error && <div className="alert alert-error">{error}</div>}

      {!loading && doc && (
        <>
          <div style={{ marginBottom: 16 }}>
            <div className="table-wrap" style={{ border: '1px solid var(--border)', borderRadius: 6 }}>
              <table className="data-table">
                <tbody>
                  {Object.entries(doc.fields).length === 0 ? (
                    <tr><td className="muted">No stored fields</td></tr>
                  ) : (
                    Object.entries(doc.fields).map(([k, v]) => (
                      <tr key={k}>
                        <td className="mono muted" style={{ width: 130, verticalAlign: 'top' }}>{k}</td>
                        <td style={{ wordBreak: 'break-word' }}>
                          {v === null || v === undefined ? (
                            <span className="muted">—</span>
                          ) : isNumericArray(v) ? (
                            <span className="vec-chip" title={JSON.stringify(v)}>
                              <Sparkles size={10} /> [{v.length}-dim: {v.slice(0, 4).map((n) => Number(n.toFixed(3))).join(', ')}{v.length > 4 ? ', …' : ''}]
                            </span>
                          ) : typeof v === 'boolean' ? (
                            <span className={`badge ${v ? 'badge-green' : ''}`}>{String(v)}</span>
                          ) : typeof v === 'object' ? (
                            <code style={{ fontSize: 11.5 }}>{stringifyJsonLossless(v)}</code>
                          ) : (
                            String(v)
                          )}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {refEntries.length > 0 && (
            <div style={{ marginBottom: 16 }}>
              <div className="kpi-label" style={{ marginBottom: 8 }}>References</div>
              <div className="row" style={{ flexWrap: 'wrap', gap: 6 }}>
                {refEntries.map(([rName, targets]) =>
                  targets.map((t, idx) => (
                    <button
                      key={`${rName}:${t.kind}:${t.key}:${idx}`}
                      type="button"
                      className="ref-link-chip"
                      onClick={() => setStack((prev) => [...prev, { kind: t.kind, key: t.key }])}
                    >
                      <Link2 size={10} /> {rName} → {t.kind}/{t.key}
                    </button>
                  )),
                )}
              </div>
            </div>
          )}

          <div>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              style={{ paddingLeft: 0 }}
              onClick={() => setShowRaw((v) => !v)}
            >
              {showRaw ? 'Hide Raw JSON' : 'Raw JSON'}
            </button>
            {showRaw && (
              <pre className="code-box" style={{ marginTop: 6, maxHeight: 240 }}>
                {stringifyJsonLossless(doc.raw, 2)}
              </pre>
            )}
          </div>
        </>
      )}
    </Drawer>
  );
};
