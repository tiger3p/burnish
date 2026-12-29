import React, { useEffect, useMemo, useRef } from 'react';
import { CheckCircle2, AlertCircle, AlignLeft } from 'lucide-react';
import { formatJsonLossless } from '../../api/client';
import { Compartment, EditorState, Prec } from '@codemirror/state';
import {
  EditorView,
  keymap,
  lineNumbers,
  highlightActiveLine,
  highlightActiveLineGutter,
  drawSelection,
} from '@codemirror/view';
import {
  syntaxHighlighting,
  HighlightStyle,
  foldGutter,
  foldKeymap,
  bracketMatching,
  indentOnInput,
} from '@codemirror/language';
import { json, jsonParseLinter } from '@codemirror/lang-json';
import { defaultKeymap, history, historyKeymap, indentWithTab } from '@codemirror/commands';
import {
  autocompletion,
  closeBrackets,
  closeBracketsKeymap,
  completionKeymap,
  type Completion,
  type CompletionContext,
} from '@codemirror/autocomplete';
import { linter, lintGutter } from '@codemirror/lint';
import { tags } from '@lezer/highlight';

export interface EditorSchemaHints {
  kind?: string;
  fields?: Array<{ name: string; type: string }>;
  references?: Array<{ name: string; target_kind?: string | null }>;
}

interface JsonCodeEditorProps {
  id: string;
  value: string;
  onChange: (next: string) => void;
  onRun?: () => void;
  minHeight?: number;
  disabled?: boolean;
  ariaLabel?: string;
  schemaHints?: EditorSchemaHints;
}

const DSL_COMPLETIONS: Completion[] = [
  // Pipeline top-level keys (Burnish Query DSL v2)
  { label: 'kinds', type: 'property', detail: 'Target collections' },
  { label: 'mode', type: 'property', detail: 'nrt | fresh | {at_least}' },
  { label: 'let', type: 'property', detail: 'Reusable named expressions' },
  { label: 'query', type: 'property', detail: 'Scoring predicate' },
  { label: 'filter', type: 'property', detail: 'Non-scoring predicate (0.0 score)' },
  { label: 'similarity', type: 'property', detail: 'BM25 / provider overrides' },
  { label: 'retrieve', type: 'property', detail: 'Vector / lexical / hybrid fuse + rerank' },
  { label: 'score', type: 'property', detail: 'Terminal ranking expression' },
  { label: 'sort', type: 'property', detail: '[{by, order, missing}]' },
  { label: 'collapse', type: 'property', detail: '{by, inner_hits}' },
  { label: 'min_score', type: 'property', detail: 'Minimum final score threshold' },
  { label: 'aggs', type: 'property', detail: 'Named aggregations map' },
  { label: 'suggest', type: 'property', detail: 'Named completion suggestions map' },
  { label: 'exact_count', type: 'property', detail: 'false enables WAND early termination' },
  { label: 'source', type: 'property', detail: 'Return stored document (bool | fields[])' },
  { label: 'select', type: 'property', detail: 'Named computed value projections' },
  { label: 'include', type: 'property', detail: 'Same-HLC 1-RTT relational hydration' },
  { label: 'highlight', type: 'property', detail: 'Matched snippet marks' },
  { label: 'explain', type: 'property', detail: 'Include BM25/fusion breakdown' },
  { label: 'offset', type: 'property', detail: 'Shallow pagination offset' },
  { label: 'limit', type: 'property', detail: 'Max results' },
  { label: 'page', type: 'property', detail: 'Snapshot cursor pagination ({lifetime_ms})' },
  // Predicate operators
  { label: 'match_all', type: 'keyword', detail: 'Match all docs' },
  { label: 'match', type: 'keyword', detail: 'Analyzed full-text match' },
  { label: 'match_phrase', type: 'keyword', detail: 'Analyzed phrase match' },
  { label: 'multi_match', type: 'keyword', detail: 'Multi-field analyzed match' },
  { label: 'query_string', type: 'keyword', detail: 'Parsed query string' },
  { label: 'term', type: 'keyword', detail: 'Exact scalar/string term' },
  { label: 'terms', type: 'keyword', detail: 'Set membership (values[])' },
  { label: 'exists', type: 'keyword', detail: 'Field existence check' },
  { label: 'range', type: 'keyword', detail: 'Schema-inferred range (gt/gte/lt/lte)' },
  { label: 'prefix', type: 'keyword', detail: 'Prefix dictionary expansion' },
  { label: 'wildcard', type: 'keyword', detail: 'Wildcard dictionary expansion' },
  { label: 'fuzzy', type: 'keyword', detail: 'Fuzzy edit-distance expansion' },
  { label: 'regex', type: 'keyword', detail: 'Regex dictionary expansion' },
  { label: 'positions', type: 'keyword', detail: 'Recursive positional/span algebra' },
  { label: 'json_nested', type: 'keyword', detail: 'Correlated nested JSON predicate' },
  { label: 'cmp', type: 'keyword', detail: 'Expression comparison ({op, left, right})' },
  { label: 'and', type: 'keyword', detail: 'Logical conjunction [...]' },
  { label: 'or', type: 'keyword', detail: 'Logical disjunction [...]' },
  { label: 'not', type: 'keyword', detail: 'Logical negation' },
  { label: 'bool', type: 'keyword', detail: 'Boolean {must, filter, should, must_not}' },
  { label: 'relation', type: 'keyword', detail: 'Composable relational semi-join' },
  { label: 'targets', type: 'property', detail: 'Target collections (omit for polymorphic)' },
  { label: 'direction', type: 'property', detail: 'outgoing | incoming' },
  { label: 'where', type: 'property', detail: 'Nested predicate filter' },
  // Expression & Retrieve keywords
  { label: 'rel', type: 'keyword', detail: 'Relation reduction ({rel, reduce, field})' },
  { label: 'reduce', type: 'property', detail: 'count | count_values | min | max | sum | avg' },
  { label: 'var', type: 'keyword', detail: 'Variable reference ({"var": "score"})' },
  { label: 'vector', type: 'property', detail: 'Dense/sparse/multi-dense vector query' },
  { label: 'nearest', type: 'property', detail: 'Nearest-neighbor vector input' },
  { label: 'dense', type: 'property', detail: 'Dense float array' },
  { label: 'fuse', type: 'property', detail: '"dbsf" | {"rrf": 60}' },
  { label: 'branches', type: 'property', detail: 'Multi-branch retrieval list' },
  { label: 'rerank', type: 'property', detail: 'Model rerank stage list' },
];

const cmHighlight = HighlightStyle.define([
  { tag: tags.propertyName, color: 'var(--code-key)', fontWeight: '600' },
  { tag: tags.string, color: 'var(--ok)' },
  { tag: tags.number, color: 'var(--warn)' },
  { tag: [tags.bool, tags.null], color: 'var(--pool-native)', fontWeight: '600' },
  { tag: [tags.punctuation, tags.brace, tags.squareBracket], color: 'var(--text-muted)' },
  { tag: tags.invalid, color: 'var(--danger)', textDecoration: 'underline wavy var(--danger)' },
]);

const cmBaseTheme = EditorView.theme({
  '&': {
    height: '100%',
    backgroundColor: 'var(--bg-code)',
    color: 'var(--text-primary)',
    fontFamily: 'var(--font-mono)',
    fontSize: '12.5px',
  },
  '&.cm-focused': {
    outline: 'none',
  },
  '.cm-scroller': {
    fontFamily: 'var(--font-mono)',
    lineHeight: '1.58',
    overflow: 'auto',
  },
  '.cm-content': {
    padding: '10px 0',
    caretColor: 'var(--text-primary)',
  },
  '.cm-line': {
    padding: '0 12px 0 8px',
  },
  '.cm-gutters': {
    backgroundColor: 'var(--bg-subtle)',
    color: 'var(--text-muted)',
    borderRight: '1px solid var(--border)',
    fontSize: '11.5px',
  },
  '.cm-activeLineGutter': {
    backgroundColor: 'var(--bg-hover)',
    color: 'var(--text-primary)',
  },
  '.cm-activeLine': {
    backgroundColor: 'var(--accent-soft)',
  },
  '.cm-selectionBackground, ::selection': {
    backgroundColor: 'rgba(37, 99, 235, 0.22) !important',
  },
  '.cm-cursor': {
    borderLeftColor: 'var(--text-primary)',
  },
  '.cm-matchingBracket': {
    backgroundColor: 'var(--accent-soft)',
    outline: '1px solid var(--accent-border)',
    borderRadius: '2px',
  },
  '.cm-foldPlaceholder': {
    backgroundColor: 'var(--bg-subtle)',
    border: '1px solid var(--border)',
    color: 'var(--text-muted)',
    padding: '0 5px',
    borderRadius: '3px',
  },
  '.cm-tooltip': {
    backgroundColor: 'var(--bg-surface)',
    border: '1px solid var(--border-strong)',
    borderRadius: '6px',
    boxShadow: 'var(--shadow-md)',
    color: 'var(--text-primary)',
    overflow: 'hidden',
  },
  '.cm-tooltip-autocomplete > ul': {
    fontFamily: 'var(--font-mono)',
    fontSize: '12px',
    maxHeight: '220px',
  },
  '.cm-tooltip-autocomplete ul li': {
    padding: '4px 10px',
  },
  '.cm-tooltip-autocomplete ul li[aria-selected]': {
    backgroundColor: 'var(--accent)',
    color: 'var(--accent-fg)',
  },
  '.cm-completionDetail': {
    marginLeft: '10px',
    fontSize: '11px',
    opacity: '0.78',
    fontStyle: 'normal',
    fontFamily: 'var(--font-sans)',
  },
  '.cm-diagnostic-error': {
    borderLeft: '3px solid var(--danger)',
    padding: '5px 8px',
    fontSize: '12px',
    fontFamily: 'var(--font-mono)',
  },
  '.cm-lintRange-error': {
    backgroundImage: 'none',
    textDecoration: 'underline wavy var(--danger)',
  },
});

export const JsonCodeEditor: React.FC<JsonCodeEditorProps> = ({
  id,
  value,
  onChange,
  onRun,
  minHeight = 320,
  disabled = false,
  ariaLabel = 'JSON editor',
  schemaHints,
}) => {
  const hostRef = useRef<HTMLDivElement>(null);
  const viewRef = useRef<EditorView | null>(null);
  const readOnlyCompRef = useRef<Compartment>(new Compartment());
  const onChangeRef = useRef(onChange);
  const onRunRef = useRef(onRun);
  const hintsRef = useRef(schemaHints);
  const syncingFromPropRef = useRef(false);

  onChangeRef.current = onChange;
  onRunRef.current = onRun;
  hintsRef.current = schemaHints;

  const lineCount = useMemo(() => Math.max(1, value.split('\n').length), [value]);

  const parseStatus = useMemo(() => {
    const trimmed = value.trim();
    if (!trimmed) return { valid: true, message: 'Empty body' };
    try {
      JSON.parse(trimmed);
      return { valid: true, message: `Valid JSON · ${lineCount} line${lineCount === 1 ? '' : 's'}` };
    } catch (err) {
      return { valid: false, message: err instanceof Error ? err.message : 'Invalid JSON' };
    }
  }, [value, lineCount]);

  useEffect(() => {
    const host = hostRef.current;
    if (!host) return;

    const schemaCompletionSource = (context: CompletionContext) => {
      const word = context.matchBefore(/[\w_]*/);
      if (!word || (word.from === word.to && !context.explicit)) return null;
      // Trigger inside quoted strings or explicit Ctrl+Space
      const charBefore = word.from > 0 ? context.state.sliceDoc(word.from - 1, word.from) : '';
      if (!context.explicit && charBefore !== '"') return null;

      const options: Completion[] = [];
      const hints = hintsRef.current;
      if (hints?.kind) {
        options.push({ label: hints.kind, type: 'class', detail: 'collection', boost: 3 });
      }
      for (const f of hints?.fields ?? []) {
        options.push({ label: f.name, type: 'variable', detail: f.type, boost: 2 });
      }
      for (const r of hints?.references ?? []) {
        options.push({
          label: r.name,
          type: 'interface',
          detail: r.target_kind ? `→ ${r.target_kind}` : 'reference',
          boost: 2,
        });
      }
      options.push(...DSL_COMPLETIONS);

      return {
        from: word.from,
        options,
        validFor: /^[\w_]*$/,
      };
    };

    const runBinding = Prec.highest(
      keymap.of([
        {
          key: 'Mod-Enter',
          run: () => {
            onRunRef.current?.();
            return true;
          },
        },
      ]),
    );

    const state = EditorState.create({
      doc: value,
      extensions: [
        lineNumbers(),
        highlightActiveLineGutter(),
        highlightActiveLine(),
        foldGutter(),
        lintGutter(),
        drawSelection(),
        history(),
        indentOnInput(),
        bracketMatching(),
        closeBrackets(),
        json(),
        linter(jsonParseLinter(), { delay: 220 }),
        autocompletion({ override: [schemaCompletionSource], activateOnTyping: true }),
        syntaxHighlighting(cmHighlight),
        cmBaseTheme,
        runBinding,
        keymap.of([
          ...closeBracketsKeymap,
          ...completionKeymap,
          ...foldKeymap,
          ...historyKeymap,
          ...defaultKeymap,
          indentWithTab,
        ]),
        readOnlyCompRef.current.of([
          EditorState.readOnly.of(disabled),
          EditorView.editable.of(!disabled),
        ]),
        EditorView.contentAttributes.of({
          id,
          'aria-label': ariaLabel,
          spellcheck: 'false',
        }),
        EditorView.updateListener.of((update) => {
          if (update.docChanged && !syncingFromPropRef.current) {
            onChangeRef.current(update.state.doc.toString());
          }
        }),
      ],
    });

    const view = new EditorView({ state, parent: host });
    viewRef.current = view;

    return () => {
      view.destroy();
      viewRef.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id, ariaLabel]);

  // Sync external value updates (template switches, tab switches, format) without triggering feedback onChange
  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    const current = view.state.doc.toString();
    if (current !== value) {
      syncingFromPropRef.current = true;
      view.dispatch({
        changes: { from: 0, to: current.length, insert: value },
      });
      syncingFromPropRef.current = false;
    }
  }, [value]);

  // Sync disabled/readOnly cleanly
  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    view.dispatch({
      effects: readOnlyCompRef.current.reconfigure([
        EditorState.readOnly.of(disabled),
        EditorView.editable.of(!disabled),
      ]),
    });
  }, [disabled]);

  const formatJson = () => {
    if (disabled) return;
    try {
      onChange(formatJsonLossless(value, 2));
    } catch {
      // ignore invalid JSON
    }
  };

  return (
    <div className="json-editor-shell">
      <div ref={hostRef} className="cm-editor-host" style={{ minHeight }} />

      <div className="json-editor-status">
        <span className="row" style={{ gap: 5, color: parseStatus.valid ? 'var(--ok)' : 'var(--danger)', minWidth: 0, overflow: 'hidden' }}>
          {parseStatus.valid ? <CheckCircle2 size={12} style={{ flexShrink: 0 }} /> : <AlertCircle size={12} style={{ flexShrink: 0 }} />}
          <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{parseStatus.message}</span>
        </span>
        <div className="row" style={{ gap: 6, flexShrink: 0 }}>
          <span className="muted" style={{ fontSize: 10.5 }}>Ctrl+Space complete</span>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            style={{ padding: '2px 7px', fontSize: 11 }}
            disabled={disabled || !parseStatus.valid || !value.trim()}
            onClick={formatJson}
          >
            <AlignLeft size={11} /> Format
          </button>
        </div>
      </div>
    </div>
  );
};
