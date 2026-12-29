import React, { useEffect, useMemo, useRef, useState } from 'react';
import { ApiError, apiRequest } from '../../api/client';
import type { AnalyzeResult, CollectionInfo } from '../../api/types';

interface AnalyzerPanelProps {
  collection: CollectionInfo;
  initialField?: string | null;
}

type AnalyzerMode = 'default' | 'simple' | 'keyword' | 'field';

export const AnalyzerPanel: React.FC<AnalyzerPanelProps> = ({ collection, initialField }) => {
  const textFields = useMemo(
    () => (collection.schema.fields ?? []).filter((f) => f.type === 'text' && f.indexed !== false),
    [collection],
  );

  const [mode, setMode] = useState<AnalyzerMode>(() =>
    initialField && textFields.some((f) => f.name === initialField) ? 'field' : 'default',
  );
  const [selectedField, setSelectedField] = useState(
    () => (initialField && textFields.some((f) => f.name === initialField) ? initialField : textFields[0]?.name ?? ''),
  );
  const [text, setText] = useState('Burnish 한국어 분산 검색 테스트');
  const [result, setResult] = useState<AnalyzeResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const reqSeqRef = useRef(0);
  const textFieldsRef = useRef(textFields);
  textFieldsRef.current = textFields;

  useEffect(() => {
    if (initialField && textFieldsRef.current.some((f) => f.name === initialField)) {
      setMode('field');
      setSelectedField(initialField);
    }
  }, [initialField]);

  useEffect(() => {
    if (textFields.length === 0) {
      setSelectedField('');
      setMode((m) => (m === 'field' ? 'default' : m));
    } else {
      setSelectedField((prev) => (textFields.some((f) => f.name === prev) ? prev : textFields[0].name));
    }
  }, [textFields]);

  // Live instant tokenization (180ms debounce — zero "Submit" button friction, zero explanatory paragraphs!)
  useEffect(() => {
    const trimmed = text.trim();
    if (!trimmed) {
      reqSeqRef.current++;
      setResult(null);
      setError(null);
      return;
    }
    if (mode === 'field' && !selectedField) {
      reqSeqRef.current++;
      setResult(null);
      return;
    }
    const seq = ++reqSeqRef.current;
    const timer = setTimeout(() => {
      const payload =
        mode === 'field'
          ? { kind: collection.kind, field: selectedField, text: trimmed }
          : { analyzer: mode, text: trimmed };
      apiRequest<AnalyzeResult>('POST', '/v1/analyze', payload)
        .then((res) => {
          if (seq === reqSeqRef.current) {
            setResult(res);
            setError(null);
          }
        })
        .catch((err) => {
          if (seq === reqSeqRef.current) {
            setError(err instanceof ApiError ? `${err.code}${err.detail ? `: ${err.detail}` : ''}` : 'Analyze failed');
          }
        });
    }, 180);
    return () => {
      reqSeqRef.current++;
      clearTimeout(timer);
    };
  }, [mode, selectedField, text, collection.kind]);

  return (
    <div className="panel">
      <div className="panel-head" style={{ flexWrap: 'wrap', gap: 10 }}>
        <div className="segmented">
          <button type="button" className={mode === 'default' ? 'active' : ''} onClick={() => setMode('default')}>
            CJK 2-gram (default)
          </button>
          <button type="button" className={mode === 'simple' ? 'active' : ''} onClick={() => setMode('simple')}>
            Word (simple)
          </button>
          <button type="button" className={mode === 'keyword' ? 'active' : ''} onClick={() => setMode('keyword')}>
            Exact (keyword)
          </button>
          {textFields.length > 0 && (
            <button type="button" className={mode === 'field' ? 'active' : ''} onClick={() => setMode('field')}>
              Field
            </button>
          )}
        </div>

        {mode === 'field' && textFields.length > 0 && (
          <select
            id="an-field-sel"
            name="an_field"
            aria-label="Collection text field"
            value={selectedField}
            onChange={(e) => setSelectedField(e.target.value)}
            style={{ width: 180 }}
          >
            {textFields.map((f) => (
              <option key={f.name} value={f.name}>
                {f.name} ({f.analyzer || 'default'})
              </option>
            ))}
          </select>
        )}
      </div>

      <div className="panel-body">
        <div className="field" style={{ marginBottom: 16 }}>
          <textarea
            id="an-text-live"
            name="an_text"
            aria-label="Text to tokenize"
            rows={2}
            placeholder="Type text to see live tokens…"
            value={text}
            onChange={(e) => setText(e.target.value)}
          />
        </div>

        {error && <div className="alert alert-error">{error}</div>}

        {result && (
          <div>
            <div className="row" style={{ justifyContent: 'space-between', marginBottom: 8 }}>
              <span className="kpi-label">Tokens ({result.tokens.length})</span>
              <span className="badge mono">{result.analyzer}</span>
            </div>
            <div className="token-grid">
              {result.tokens.map((tok, idx) => (
                <div key={`${tok.text}-${idx}`} className="token-pill">
                  <div className="term">{tok.text}</div>
                  <div className="meta tabular">#{tok.position} · {tok.start_offset}..{tok.end_offset}</div>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
