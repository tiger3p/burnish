import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Upload,
  FileSpreadsheet,
  FileJson,
  CheckCircle2,
  AlertTriangle,
  Sparkles,
  XCircle,
  Table2,
  Trash2,
} from 'lucide-react';
import { ApiError, apiRequest, formatBytes, parseJsonLossless } from '../../api/client';
import type { BulkItemResult, BulkResult, CollectionInfo } from '../../api/types';
import { Drawer } from '../Drawer';
import { type InputFormat, StreamingCsvParser, detectFormat } from './csvParser';

import {
  type ColumnMapping,
  type ColumnType,
  DEFAULT_BATCH_SIZE,
  MAX_APPEND_CONCURRENCY,
  MAX_DISPLAYED_REJECTIONS,
  MAX_PAGE_BYTES,
  PREVIEW_SAMPLE_BYTES,
  STREAM_CHUNK_BYTES,
  type StreamProgress,
  buildCsvItem,
  buildExampleCsv,
  buildExampleNdjson,
  estimateJsonBytes,
  inferColumnMapping,
  isWholeJsonDocumentSample,
  normalizeBulkObject,
  parseJsonlSample,
} from './bulkImportHelpers';
interface BulkImportDrawerProps {
  open: boolean;
  collection: CollectionInfo | null;
  onClose: () => void;
  onImported: (summary: string) => void;
}

export const BulkImportDrawer: React.FC<BulkImportDrawerProps> = ({
  open,
  collection,
  onClose,
  onImported,
}) => {
  const [text, setText] = useState('');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [fileSample, setFileSample] = useState('');
  const [formatOverride, setFormatOverride] = useState<InputFormat>('auto');
  const [csvDelimiter, setCsvDelimiter] = useState<string>(',');
  const [hasHeader, setHasHeader] = useState(true);
  const [keyColIdx, setKeyColIdx] = useState<number>(0);
  const [keyPrefix, setKeyPrefix] = useState('row');
  const [mappings, setMappings] = useState<ColumnMapping[]>([]);
  const [dragging, setDragging] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [progress, setProgress] = useState<StreamProgress | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<BulkResult | null>(null);
  const [rejectedItems, setRejectedItems] = useState<BulkItemResult[]>([]);
  const [totalRejectedSeen, setTotalRejectedSeen] = useState(0);

  const fileRef = useRef<HTMLInputElement>(null);
  const cancelRef = useRef(false);
  const activeHandleRef = useRef<{ id: string; epoch: number } | null>(null);

  // Cancel any active streaming ingest session if the user navigates away mid-upload.
  useEffect(() => {
    return () => {
      cancelRef.current = true;
      const h = activeHandleRef.current;
      activeHandleRef.current = null;
      if (h) {
        void apiRequest('POST', '/v1/ingest/cancel', { id: h.id, epoch: h.epoch }).catch(() => {});
      }
    };
  }, []);

  const defaultKind = collection?.kind ?? '';
  const sampleSource = selectedFile ? fileSample : text;
  const activeFormat = useMemo(
    () => detectFormat(selectedFile?.name ?? null, sampleSource, formatOverride),
    [selectedFile, sampleSource, formatOverride],
  );
  const effectiveDelimiter = activeFormat === 'tsv' ? '\t' : csvDelimiter;

  // Parse CSV/TSV preview rows (from 64 KiB file sample or pasted text)
  const csvPreview = useMemo(() => {
    if (activeFormat === 'jsonl' || !sampleSource.trim()) {
      return { headers: [] as string[], rows: [] as string[][], error: null as string | null };
    }
    try {
      const parser = new StreamingCsvParser(effectiveDelimiter);
      // Drop potentially truncated last line when previewing a large sliced file sample
      const isTruncatedSample = Boolean(selectedFile && selectedFile.size > PREVIEW_SAMPLE_BYTES);
      const previewText = isTruncatedSample
        ? sampleSource.slice(0, Math.max(0, sampleSource.lastIndexOf('\n') + 1)) || sampleSource
        : sampleSource;
      const parsed = parser.feed(previewText);
      const tail = isTruncatedSample ? [] : parser.finish();
      const all = [...parsed, ...tail];
      if (all.length === 0) return { headers: [], rows: [], error: null };
      if (hasHeader) {
        return { headers: all[0], rows: all.slice(1, 6), error: null };
      }
      const cols = all[0].map((_, idx) => `col_${idx}`);
      return { headers: cols, rows: all.slice(0, 5), error: null };
    } catch (err) {
      return {
        headers: [],
        rows: [],
        error: err instanceof Error ? err.message : 'CSV parse error',
      };
    }
  }, [activeFormat, sampleSource, effectiveDelimiter, hasHeader, selectedFile]);

  // Synchronize column mapping table whenever detected CSV headers change
  const headerSignature = csvPreview.headers.join('\u0000');
  useEffect(() => {
    if (activeFormat === 'jsonl' || csvPreview.headers.length === 0) {
      setMappings([]);
      return;
    }
    const inferred = inferColumnMapping(csvPreview.headers, collection);
    setMappings(inferred);
    const keyIdx = inferred.findIndex((m) => m.source === 'key' || m.source === '_key' || m.source === 'id');
    setKeyColIdx(keyIdx >= 0 ? keyIdx : -1);
  }, [headerSignature, activeFormat, collection]);

  // Paste-mode JSONL validation preview
  const jsonlRows = useMemo(() => {
    if (activeFormat !== 'jsonl' || selectedFile) return [];
    return parseJsonlSample(text, defaultKind);
  }, [activeFormat, selectedFile, text, defaultKind]);

  const jsonlValidItems = useMemo(() => jsonlRows.filter((r) => r.item).map((r) => r.item!), [jsonlRows]);
  const jsonlInvalidRows = useMemo(() => jsonlRows.filter((r) => r.error), [jsonlRows]);

  const loadFile = async (file: File) => {
    setError(null);
    setResult(null);
    setProgress(null);
    setRejectedItems([]);
    setTotalRejectedSeen(0);
    setSelectedFile(file);
    try {
      // Read ONLY the first 64 KiB sample so 100MB+ files never spike browser RAM.
      const sample = await file.slice(0, PREVIEW_SAMPLE_BYTES).text();
      setFileSample(sample);
      const det = detectFormat(file.name, sample, 'auto');
      setFormatOverride('auto');
      if (det === 'tsv') setCsvDelimiter('\t');
      else if (det === 'csv') setCsvDelimiter(',');
    } catch {
      setError('Failed to sample dropped file.');
      setSelectedFile(null);
      setFileSample('');
    }
  };

  const clearFile = () => {
    setSelectedFile(null);
    setFileSample('');
    setResult(null);
    setProgress(null);
    setError(null);
  };

  const handleCancelActive = async () => {
    cancelRef.current = true;
    setProgress((p) => (p ? { ...p, phase: 'cancelling' } : p));
    const h = activeHandleRef.current;
    if (h) {
      try {
        await apiRequest<BulkResult>('POST', '/v1/ingest/cancel', { id: h.id, epoch: h.epoch });
      } catch {
        // Ignore cancel race if session already sealed or cancelled
      }
    }
  };

  /**
   * Yields normalized bulk item objects one-by-one from either a streaming `File` (256 KiB slices)
   * or the pasted textarea without ever materializing a full file array in RAM.
   */
  async function* streamItems(
    onBytesRead: (bytes: number) => void,
  ): AsyncGenerator<Record<string, unknown>, void, void> {
    if (activeFormat === 'jsonl') {
      if (!selectedFile) {
        const rows = parseJsonlSample(text, defaultKind);
        for (const r of rows) {
          if (r.error || !r.item) throw new Error(`Line ${r.line}: ${r.error ?? 'Invalid JSON item'}`);
          yield r.item;
        }
        onBytesRead(new TextEncoder().encode(text).length);
        return;
      }

      // Handle whole-JSON files (`[...]`, `{"items": [...]}`, or pretty-printed JSON) while keeping
      // large multi-line NDJSON files on the 256 KiB chunked streaming path.
      if (isWholeJsonDocumentSample(fileSample)) {
        const fullText = await selectedFile.text();
        onBytesRead(selectedFile.size);
        const rows = parseJsonlSample(fullText, defaultKind);
        for (const r of rows) {
          if (r.error || !r.item) throw new Error(`Item #${r.line}: ${r.error ?? 'Invalid JSON item'}`);
          yield r.item;
        }
        return;
      }

      // True chunked JSONL streaming over `File.slice`
      const decoder = new TextDecoder('utf-8');
      let offset = 0;
      let carry = '';
      let lineNum = 0;
      let itemIdx = 0;
      while (offset < selectedFile.size) {
        if (cancelRef.current) return;
        const end = Math.min(offset + STREAM_CHUNK_BYTES, selectedFile.size);
        const buf = await selectedFile.slice(offset, end).arrayBuffer();
        offset = end;
        onBytesRead(offset);
        carry += decoder.decode(buf, { stream: offset < selectedFile.size });
        const parts = carry.split('\n');
        carry = parts.pop() ?? '';
        for (const rawLine of parts) {
          lineNum += 1;
          const trimmed = rawLine.trim();
          if (!trimmed) continue;
          const parsed: unknown = parseJsonLossless(trimmed);
          if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
            throw new Error(`Line ${lineNum}: expected JSON object.`);
          }
          yield normalizeBulkObject(parsed as Record<string, unknown>, defaultKind, itemIdx);
          itemIdx += 1;
        }
      }
      const tail = carry.trim();
      if (tail) {
        lineNum += 1;
        const parsed: unknown = parseJsonLossless(tail);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          throw new Error(`Line ${lineNum}: expected JSON object.`);
        }
        yield normalizeBulkObject(parsed as Record<string, unknown>, defaultKind, itemIdx);
      }
      return;
    }

    // Streaming RFC 4180 CSV / TSV
    const parser = new StreamingCsvParser(effectiveDelimiter);
    let skippedHeader = !hasHeader;
    let rowNum = 0;

    const processRows = function* (rows: string[][]) {
      for (const row of rows) {
        if (!skippedHeader) {
          skippedHeader = true;
          continue;
        }
        rowNum += 1;
        yield buildCsvItem(row, rowNum, defaultKind, keyColIdx, keyPrefix, mappings);
      }
    };

    if (!selectedFile) {
      yield* processRows(parser.feed(text));
      yield* processRows(parser.finish());
      onBytesRead(new TextEncoder().encode(text).length);
      return;
    }

    const decoder = new TextDecoder('utf-8');
    let offset = 0;
    while (offset < selectedFile.size) {
      if (cancelRef.current) return;
      const end = Math.min(offset + STREAM_CHUNK_BYTES, selectedFile.size);
      const buf = await selectedFile.slice(offset, end).arrayBuffer();
      offset = end;
      onBytesRead(offset);
      const chunkStr = decoder.decode(buf, { stream: offset < selectedFile.size });
      yield* processRows(parser.feed(chunkStr));
    }
    yield* processRows(parser.finish());
  }

  const handleSubmit = async () => {
    setSubmitting(true);
    setError(null);
    setResult(null);
    setRejectedItems([]);
    setTotalRejectedSeen(0);
    cancelRef.current = false;
    activeHandleRef.current = null;

    const totalBytes = selectedFile ? selectedFile.size : new TextEncoder().encode(text).length;
    const startedAt = performance.now();
    let bytesRead = 0;
    let pagesSent = 0;
    let totalSent = 0;
    let totalSucceeded = 0;
    let totalRejected = 0;
    const getActiveHandle = (): { id: string; epoch: number } | null => activeHandleRef.current;
    let chain = '0'.repeat(64);
    let handle: { id: string; epoch: number } | null = null;
    let maxConcurrency = 1;
    let maxAckPages = 0;
    const rejSamples: BulkItemResult[] = [];
    let rejSeen = 0;

    const syncProgress = (phase: StreamProgress['phase']) => {
      const elapsedSec = Math.max(0.05, (performance.now() - startedAt) / 1000);
      setProgress({
        phase,
        bytesRead,
        totalBytes,
        pages: maxAckPages,
        sent: totalSent,
        succeeded: totalSucceeded,
        rejected: totalRejected,
        rowsPerSec: Math.round(totalSent / elapsedSec),
        sessionId: handle?.id,
      });
    };

    syncProgress('starting');

    const inFlight = new Set<Promise<void>>();
    let firstError: unknown = null;

    const ensureSession = async (firstPageItems: Record<string, unknown>[]) => {
      if (handle) return;
      const kindsSet = new Set<string>();
      if (defaultKind) kindsSet.add(defaultKind);
      for (const it of firstPageItems) {
        if (typeof it.kind === 'string' && it.kind) kindsSet.add(it.kind);
      }
      const kinds = Array.from(kindsSet);
      if (kinds.length === 0) throw new Error('Missing collection kind for ingest session.');
      const beg = await apiRequest<BulkResult>('POST', '/v1/ingest/begin', { kinds });
      if (!beg.handle || beg.decision !== 'accepted' || beg.phase !== 'open') {
        throw new Error(`Ingest begin rejected (decision=${beg.decision}, phase=${beg.phase}).`);
      }
      handle = beg.handle;
      activeHandleRef.current = handle;
      chain = beg.chain ?? chain;
      maxConcurrency = Math.min(Math.max(beg.append_slots ?? MAX_APPEND_CONCURRENCY, 1), MAX_APPEND_CONCURRENCY);
    };

    const cancelActiveSessionBestEffort = async () => {
      const curHandle = getActiveHandle();
      if (!curHandle) return;
      try {
        await apiRequest<BulkResult>('POST', '/v1/ingest/cancel', { id: curHandle.id, epoch: curHandle.epoch });
      } catch {
        // Best-effort cancel (session may already be cancelled/sealed)
      }
    };

    const dispatchPage = async (pageItems: Record<string, unknown>[]) => {
      if (pageItems.length === 0 || cancelRef.current) return;
      await ensureSession(pageItems);
      if (cancelRef.current) return;
      if (!handle) throw new Error('Ingest session failed to initialize.');

      // Backpressure: wait for at least one in-flight slot before dispatching beyond `append_slots`.
      while (inFlight.size >= maxConcurrency) {
        await Promise.race(inFlight);
        if (cancelRef.current) return;
        if (firstError) throw firstError;
      }

      const activeHandle = handle;
      const first = totalSent;
      const pageNum = pagesSent;
      pagesSent += 1;
      totalSent += pageItems.length;

      const body: Record<string, unknown> = {
        id: activeHandle.id,
        epoch: activeHandle.epoch,
        page: pageNum,
        first,
        items: pageItems,
      };
      if (defaultKind) body.default_kind = defaultKind;

      const task = (async () => {
        try {
          const appRes = await apiRequest<BulkResult>('POST', '/v1/ingest/append', body);
          if (appRes.decision !== 'accepted' || appRes.phase === 'failed' || appRes.phase === 'cancelled') {
            throw new Error(
              `Ingest append page ${pageNum} rejected (decision=${appRes.decision}, phase=${appRes.phase}${appRes.failure && appRes.failure !== 'none' ? `, failure=${appRes.failure}` : ''}).`,
            );
          }
          if (cancelRef.current || firstError) return;
          const ackPages = appRes.pages ?? pageNum + 1;
          if (ackPages > maxAckPages) {
            maxAckPages = ackPages;
            if (appRes.handle) {
              handle = appRes.handle;
              activeHandleRef.current = handle;
            }
            if (appRes.chain) chain = appRes.chain;
            totalSucceeded = appRes.succeeded;
            totalRejected = Math.max(0, appRes.terminal - appRes.succeeded);
          }

          if (appRes.results) {
            let addedRej = false;
            for (const it of appRes.results) {
              if (it.status !== 'applied' && it.status !== 'ok' && it.status !== 'succeeded') {
                rejSeen += 1;
                if (rejSamples.length < MAX_DISPLAYED_REJECTIONS) {
                  rejSamples.push(it);
                  addedRej = true;
                }
              }
            }
            if (addedRej) setRejectedItems([...rejSamples]);
            setTotalRejectedSeen(rejSeen);
          }
          syncProgress('streaming');
        } catch (err) {
          if (!firstError) firstError = err;
        }
      })();

      inFlight.add(task);
      void task.finally(() => {
        inFlight.delete(task);
      });
    };

    const finishCancelled = async () => {
      // Cancel server session FIRST to wake any pages blocked on `ingest_cond`, then settle all tasks.
      await cancelActiveSessionBestEffort();
      if (inFlight.size > 0) await Promise.allSettled(inFlight);
      syncProgress('cancelled');
      setError('Import cancelled by user.');
    };

    try {
      let pageBatch: Record<string, unknown>[] = [];
      let pageBytes = 0;

      for await (const item of streamItems((b) => {
        bytesRead = b;
      })) {
        if (cancelRef.current || firstError) break;
        const itemBytes = estimateJsonBytes(item) + 48;
        if (pageBatch.length > 0 && (pageBatch.length >= DEFAULT_BATCH_SIZE || pageBytes + itemBytes > MAX_PAGE_BYTES)) {
          await dispatchPage(pageBatch);
          pageBatch = [];
          pageBytes = 0;
          if (cancelRef.current || firstError) break;
        }
        pageBatch.push(item);
        pageBytes += itemBytes;
      }

      if (cancelRef.current) {
        await finishCancelled();
        return;
      }
      if (firstError) throw firstError;

      if (pageBatch.length > 0) {
        await dispatchPage(pageBatch);
      }

      if (cancelRef.current) {
        await finishCancelled();
        return;
      }

      while (inFlight.size > 0) {
        await Promise.race(inFlight);
        if (cancelRef.current) {
          await finishCancelled();
          return;
        }
        if (firstError) throw firstError;
      }

      const finalHandle = getActiveHandle();
      if (!finalHandle || totalSent === 0) {
        setError('No valid records found to import.');
        syncProgress('error');
        return;
      }

      syncProgress('sealing');
      const sealRes = await apiRequest<BulkResult>('POST', '/v1/ingest/seal', {
        id: finalHandle.id,
        epoch: finalHandle.epoch,
        pages: pagesSent,
        items: totalSent,
        digest: chain,
      });

      const finalResult: BulkResult = {
        ...sealRes,
        results: rejSamples.length > 0 ? rejSamples : sealRes.results,
      };
      setResult(finalResult);
      totalSucceeded = sealRes.succeeded;
      totalRejected = Math.max(0, sealRes.terminal - sealRes.succeeded);
      syncProgress('done');

      if (sealRes.phase === 'failed' || sealRes.decision !== 'accepted') {
        setError(`Ingest seal failed (decision=${sealRes.decision}, phase=${sealRes.phase}).`);
        return;
      }
      if (totalRejected > 0) {
        onImported(
          `Ingested ${sealRes.succeeded}/${sealRes.received} items (${totalRejected} rejected) across ${pagesSent} streaming page(s).`,
        );
      } else {
        onImported(`Stream-imported ${sealRes.succeeded}/${sealRes.received} items across ${pagesSent} page(s).`);
      }
    } catch (err) {
      if (cancelRef.current) {
        await finishCancelled();
        return;
      }
      if (!firstError) firstError = err;
      // Cancel session FIRST (waking any blocked `ingest_cond` pages on server immediately),
      // THEN settle all in-flight tasks before setting terminal error state so late responses
      // can never overwrite `progress.phase` or `activeHandleRef`.
      await cancelActiveSessionBestEffort();
      if (inFlight.size > 0) {
        await Promise.allSettled(inFlight);
      }
      syncProgress('error');
      setError(
        err instanceof ApiError
          ? `${err.code}${err.path ? ` @ ${err.path}` : ''}${err.detail ? `: ${err.detail}` : ''}`
          : err instanceof Error
            ? err.message
            : 'Streaming import failed',
      );
    } finally {
      activeHandleRef.current = null;
      setSubmitting(false);
    }
  };

  const canSubmit = useMemo(() => {
    if (submitting) return false;
    if (selectedFile) {
      if (activeFormat !== 'jsonl') return csvPreview.headers.length > 0 && !csvPreview.error && Boolean(defaultKind);
      return selectedFile.size > 0;
    }
    if (!text.trim()) return false;
    if (activeFormat !== 'jsonl') return csvPreview.headers.length > 0 && !csvPreview.error && Boolean(defaultKind);
    return jsonlValidItems.length > 0 && jsonlInvalidRows.length === 0;
  }, [submitting, selectedFile, activeFormat, csvPreview, defaultKind, text, jsonlValidItems.length, jsonlInvalidRows.length]);

  const rejectedCount = result ? Math.max(0, result.terminal - result.succeeded) : 0;
  const pct =
    progress && progress.totalBytes > 0
      ? Math.min(100, Math.round((progress.bytesRead / progress.totalBytes) * 100))
      : progress?.phase === 'done'
        ? 100
        : 0;

  return (
    <Drawer
      open={open}
      width={720}
      title={`Streaming Bulk Import${defaultKind ? ` — ${defaultKind}` : ''}`}
      subtitle="Chunked streaming CSV, TSV, and JSONL/NDJSON ingest via /v1/ingest/{begin,append,seal} (handles 100MB+ files with O(1) browser memory)."
      onClose={() => {
        if (!submitting) onClose();
      }}
      footer={
        <>
          {submitting ? (
            <button type="button" className="btn btn-danger" onClick={() => void handleCancelActive()}>
              <XCircle size={13} /> Cancel Upload
            </button>
          ) : (
            <button type="button" className="btn" onClick={onClose}>
              {result ? 'Done' : 'Cancel'}
            </button>
          )}
          <button
            type="button"
            className="btn btn-primary"
            disabled={!canSubmit}
            onClick={() => void handleSubmit()}
          >
            <Upload size={13} />{' '}
            {submitting
              ? `Streaming… (${progress?.sent ?? 0} rows)`
              : selectedFile
                ? `Stream ${selectedFile.name}`
                : activeFormat === 'jsonl'
                  ? `Stream ${jsonlValidItems.length} Item${jsonlValidItems.length === 1 ? '' : 's'}`
                  : `Stream ${activeFormat.toUpperCase()} Rows`}
          </button>
        </>
      }
    >
      {error && <div className="alert alert-error">{error}</div>}

      {result && result.decision === 'accepted' && result.phase !== 'failed' && rejectedCount === 0 && (
        <div className="alert alert-ok" style={{ justifyContent: 'flex-start', gap: 8 }}>
          <CheckCircle2 size={15} style={{ flexShrink: 0 }} />
          <span>
            Ingested <strong>{result.succeeded} / {result.received}</strong> items across{' '}
            <strong>{result.pages ?? progress?.pages ?? 1}</strong> page(s) (phase: <code>{result.phase}</code>).
          </span>
        </div>
      )}

      {result && result.decision === 'accepted' && result.phase !== 'failed' && rejectedCount > 0 && (
        <div className="alert alert-warn" style={{ justifyContent: 'flex-start', gap: 8 }}>
          <AlertTriangle size={15} style={{ flexShrink: 0 }} />
          <span>
            Partial ingest: <strong>{result.succeeded} / {result.received}</strong> applied,{' '}
            <strong>{rejectedCount} rejected</strong> (phase: <code>{result.phase}</code>). Inspect diagnostics below.
          </span>
        </div>
      )}

      {/* Live streaming progress bar */}
      {progress && (submitting || progress.phase === 'done' || progress.phase === 'cancelled') && (
        <div className="ops-preview-box" style={{ marginBottom: 12 }}>
          <div className="row" style={{ justifyContent: 'space-between', fontSize: 12, marginBottom: 6 }}>
            <strong>
              {progress.phase === 'starting' && 'Opening ingest session…'}
              {progress.phase === 'streaming' && `Streaming page #${progress.pages + 1}…`}
              {progress.phase === 'sealing' && 'Sealing & flushing Shard-Raft indexes…'}
              {progress.phase === 'cancelling' && 'Cancelling ingest session…'}
              {progress.phase === 'done' && 'Ingest sealed'}
              {progress.phase === 'cancelled' && 'Ingest cancelled'}
            </strong>
            <span className="mono muted">
              {pct}% · {formatBytes(progress.bytesRead)} / {formatBytes(progress.totalBytes)}
            </span>
          </div>
          <div className="ingest-progress-track">
            <div className="ingest-progress-fill" style={{ width: `${pct}%` }} />
          </div>
          <div className="row" style={{ gap: 14, marginTop: 6, fontSize: 11.5 }} >
            <span className="mono">pages: <strong>{progress.pages}</strong></span>
            <span className="mono">sent: <strong>{progress.sent}</strong></span>
            <span className="mono" style={{ color: 'var(--ok)' }}>applied: <strong>{progress.succeeded}</strong></span>
            {progress.rejected > 0 && (
              <span className="mono" style={{ color: 'var(--warn)' }}>rejected: <strong>{progress.rejected}</strong></span>
            )}
            <span className="mono muted">{progress.rowsPerSec} rows/s</span>
          </div>
        </div>
      )}

      {/* Drag-and-drop file target */}
      <input
        ref={fileRef}
        id="bulk-import-file"
        name="bulkImportFile"
        type="file"
        aria-label="Choose CSV, TSV, JSON, or NDJSON file to stream import"
        accept=".csv,.tsv,.json,.ndjson,.jsonl,text/csv,text/tab-separated-values,application/json,application/x-ndjson,text/plain"
        style={{ display: 'none' }}
        onChange={(e) => {
          const f = e.target.files?.[0];
          if (f) void loadFile(f);
          e.target.value = '';
        }}
      />
      <div
        className={`dropzone ${dragging ? 'dragging' : ''}`}
        aria-label="Drop a CSV, TSV, JSON, or JSONL file here, or click to browse"
        onDragOver={(e) => {
          e.preventDefault();
          setDragging(true);
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDragging(false);
          const f = e.dataTransfer.files?.[0];
          if (f) void loadFile(f);
        }}
        onClick={() => !submitting && fileRef.current?.click()}
        role="button"
        tabIndex={0}
        onKeyDown={(e) => {
          if (!submitting && (e.key === 'Enter' || e.key === ' ')) {
            e.preventDefault();
            fileRef.current?.click();
          }
        }}
      >
        <div className="row" style={{ gap: 8, color: 'var(--accent)' }}>
          <FileSpreadsheet size={20} />
          <FileJson size={20} />
        </div>
        <div style={{ fontSize: 13, fontWeight: 600 }}>
          {selectedFile
            ? `${selectedFile.name} (${formatBytes(selectedFile.size)})`
            : 'Drop a .csv, .tsv, .jsonl, or .json file here, or click to browse'}
        </div>
        <div className="muted" style={{ fontSize: 11.5 }}>
          Files stream in 256 KiB slices via <code>/v1/ingest/*</code> — supports RFC 4180 CRLF, quoted newlines, and column/reference mapping.
        </div>
      </div>

      {selectedFile && (
        <div className="row" style={{ justifyContent: 'space-between', marginTop: 10 }}>
          <span className="badge badge-blue mono">
            Streaming File · {activeFormat.toUpperCase()} · {formatBytes(selectedFile.size)}
          </span>
          <button type="button" className="btn btn-ghost btn-sm" disabled={submitting} onClick={clearFile}>
            <Trash2 size={12} /> Switch to Paste Mode
          </button>
        </div>
      )}

      {/* Format & CSV/TSV controls */}
      <div className="row" style={{ justifyContent: 'space-between', flexWrap: 'wrap', gap: 8, marginTop: 12 }}>
        <div className="row" style={{ gap: 6 }}>
          <span className="muted" style={{ fontSize: 11.5, fontWeight: 600 }}>Format:</span>
          {(['auto', 'jsonl', 'csv', 'tsv'] as const).map((fmt) => (
            <button
              key={fmt}
              type="button"
              className={`btn btn-sm ${formatOverride === fmt ? 'btn-primary' : 'btn-ghost'}`}
              disabled={submitting}
              onClick={() => {
                setFormatOverride(fmt);
                if (fmt === 'tsv') setCsvDelimiter('\t');
                else if (fmt === 'csv') setCsvDelimiter(',');
              }}
            >
              {fmt === 'auto' ? `Auto (${activeFormat.toUpperCase()})` : fmt.toUpperCase()}
            </button>
          ))}
        </div>
        {!selectedFile && (
          <div className="row" style={{ gap: 4 }}>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              disabled={submitting}
              onClick={() => {
                setResult(null);
                setError(null);
                setFormatOverride('jsonl');
                setText(buildExampleNdjson(collection));
              }}
            >
              <Sparkles size={12} /> JSONL Sample
            </button>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              disabled={submitting}
              onClick={() => {
                setResult(null);
                setError(null);
                setFormatOverride('csv');
                setCsvDelimiter(',');
                setText(buildExampleCsv(collection));
              }}
            >
              <Table2 size={12} /> CSV Sample
            </button>
          </div>
        )}
      </div>

      {/* Paste textarea (hidden when streaming a file directly from disk) */}
      {!selectedFile && (
        <>
          <div className="row" style={{ justifyContent: 'space-between', marginTop: 10, marginBottom: 4 }}>
            <label htmlFor="bulk-import-text" style={{ fontSize: 12, fontWeight: 600, color: 'var(--text-secondary)' }}>
              {activeFormat === 'jsonl' ? 'JSON / JSONL Payload' : `${activeFormat.toUpperCase()} Payload`}
            </label>
            {defaultKind && <span className="muted mono" style={{ fontSize: 11 }}>default kind: {defaultKind}</span>}
          </div>
          <textarea
            id="bulk-import-text"
            name="bulkImportPayload"
            className="code"
            rows={8}
            style={{ width: '100%', boxSizing: 'border-box', resize: 'vertical' }}
            placeholder={
              activeFormat === 'jsonl'
                ? '{"key": "doc-3", "fields": {"title": "Hello", "views": 10}}\n{"_key": "doc-4", "title": "World", "views": 25}'
                : 'key,title,views\ndoc-1,"Hello, World",10\ndoc-2,Burnish,25'
            }
            value={text}
            disabled={submitting}
            onChange={(e) => {
              setText(e.target.value);
              setResult(null);
            }}
          />
        </>
      )}

      {/* Interactive CSV / TSV column mapping & coercion table */}
      {activeFormat !== 'jsonl' && (
        <div className="ops-preview-box" style={{ marginTop: 12 }}>
          <div className="row" style={{ justifyContent: 'space-between', flexWrap: 'wrap', gap: 8, marginBottom: 8 }}>
            <div className="row" style={{ gap: 10, fontSize: 12 }}>
              <label htmlFor="bulk-csv-header" className="row" style={{ gap: 4, cursor: 'pointer' }}>
                <input
                  id="bulk-csv-header"
                  name="csvHasHeader"
                  type="checkbox"
                  checked={hasHeader}
                  disabled={submitting}
                  onChange={(e) => setHasHeader(e.target.checked)}
                />
                Header row
              </label>
              {activeFormat === 'csv' && (
                <label htmlFor="bulk-csv-delimiter" className="row" style={{ gap: 4 }}>
                  <span className="muted">Delimiter:</span>
                  <select
                    id="bulk-csv-delimiter"
                    name="csvDelimiter"
                    aria-label="CSV delimiter"
                    value={csvDelimiter}
                    disabled={submitting}
                    onChange={(e) => setCsvDelimiter(e.target.value)}
                    style={{ minWidth: 108, padding: '2px 6px', fontSize: 11.5 }}
                  >
                    <option value=",">Comma (,)</option>
                    <option value=";">Semi (;)</option>
                    <option value="|">Pipe (|)</option>
                    <option value={'\t'}>Tab (\t)</option>
                  </select>
                </label>
              )}
              <label htmlFor="bulk-csv-key-col" className="row" style={{ gap: 4 }}>
                <span className="muted">Key column:</span>
                <select
                  id="bulk-csv-key-col"
                  name="csvKeyColumn"
                  aria-label="Entity key column"
                  value={keyColIdx}
                  disabled={submitting}
                  onChange={(e) => setKeyColIdx(Number(e.target.value))}
                  style={{ minWidth: 130, padding: '2px 6px', fontSize: 11.5 }}
                >
                  <option value={-1}>Auto ({keyPrefix}-N)</option>
                  {mappings.map((m) => (
                    <option key={m.index} value={m.index}>
                      {m.source}
                    </option>
                  ))}
                </select>
              </label>
              {keyColIdx < 0 && (
                <input
                  id="bulk-csv-key-prefix"
                  name="csvKeyPrefix"
                  type="text"
                  aria-label="Auto key prefix"
                  value={keyPrefix}
                  disabled={submitting}
                  onChange={(e) => setKeyPrefix(e.target.value || 'row')}
                  style={{ width: 84, padding: '2px 6px', fontSize: 11.5 }}
                  placeholder="prefix"
                />
              )}
            </div>
            <span className="muted mono" style={{ fontSize: 11 }}>
              {csvPreview.headers.length} col(s)
            </span>
          </div>

          {csvPreview.error && <div className="alert alert-error" style={{ marginBottom: 8 }}>{csvPreview.error}</div>}

          {mappings.length > 0 && (
            <div style={{ maxHeight: 190, overflowY: 'auto' }}>
              <table className="csv-map-table">
                <thead>
                  <tr>
                    <th style={{ width: 28 }}>On</th>
                    <th>Source Column</th>
                    <th>Target Field / Ref</th>
                    <th style={{ width: 110 }}>Type</th>
                    <th>Sample</th>
                  </tr>
                </thead>
                <tbody>
                  {mappings.map((m, idx) => (
                    <tr key={m.index}>
                      <td>
                        <input
                          id={`csv-map-inc-${m.index}`}
                          name={`csvMapInclude_${m.index}`}
                          aria-label={`Include column ${m.source}`}
                          type="checkbox"
                          checked={m.include}
                          disabled={submitting}
                          onChange={(e) =>
                            setMappings((prev) =>
                              prev.map((row, i) => (i === idx ? { ...row, include: e.target.checked } : row)),
                            )
                          }
                        />
                      </td>
                      <td className="mono">{m.source}</td>
                      <td>
                        <input
                          id={`csv-map-target-${m.index}`}
                          name={`csvMapTarget_${m.index}`}
                          aria-label={`Target field for ${m.source}`}
                          type="text"
                          value={m.target}
                          disabled={submitting || !m.include}
                          onChange={(e) =>
                            setMappings((prev) =>
                              prev.map((row, i) => (i === idx ? { ...row, target: e.target.value } : row)),
                            )
                          }
                          style={{ width: '100%', padding: '2px 5px', fontSize: 11.5 }}
                        />
                      </td>
                      <td>
                        <select
                          id={`csv-map-type-${m.index}`}
                          name={`csvMapType_${m.index}`}
                          aria-label={`Type for ${m.source}`}
                          value={m.type}
                          disabled={submitting || !m.include}
                          onChange={(e) =>
                            setMappings((prev) =>
                              prev.map((row, i) =>
                                i === idx ? { ...row, type: e.target.value as ColumnType } : row,
                              ),
                            )
                          }
                          style={{ width: '100%', padding: '2px 4px', fontSize: 11.5 }}
                        >
                          <option value="auto">auto</option>
                          <option value="string">string</option>
                          <option value="integer">integer</option>
                          <option value="number">number</option>
                          <option value="boolean">boolean</option>
                          <option value="json">json</option>
                          <option value="reference">reference</option>
                        </select>
                        {m.type === 'reference' && (
                          <input
                            id={`csv-map-ref-${m.index}`}
                            name={`csvMapRefKind_${m.index}`}
                            aria-label={`Reference target kind for ${m.source}`}
                            type="text"
                            placeholder="target kind"
                            value={m.refTargetKind}
                            disabled={submitting || !m.include}
                            onChange={(e) =>
                              setMappings((prev) =>
                                prev.map((row, i) => (i === idx ? { ...row, refTargetKind: e.target.value } : row)),
                              )
                            }
                            style={{ width: '100%', marginTop: 3, padding: '2px 5px', fontSize: 11 }}
                          />
                        )}
                      </td>
                      <td className="mono muted" style={{ maxWidth: 130, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {csvPreview.rows[0]?.[m.index] ?? ''}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* Paste-mode JSONL live validation summary */}
      {activeFormat === 'jsonl' && !selectedFile && jsonlRows.length > 0 && (
        <div className="ops-preview-box" style={{ marginTop: 12 }}>
          <div className="row" style={{ justifyContent: 'space-between', fontSize: 12 }}>
            <span className="row" style={{ gap: 6 }}>
              {jsonlInvalidRows.length === 0 ? (
                <>
                  <CheckCircle2 size={14} style={{ color: 'var(--ok)' }} />
                  <strong>{jsonlValidItems.length} valid item{jsonlValidItems.length === 1 ? '' : 's'} ready for streaming ingest</strong>
                </>
              ) : (
                <>
                  <AlertTriangle size={14} style={{ color: 'var(--danger)' }} />
                  <strong>
                    {jsonlInvalidRows.length} validation error{jsonlInvalidRows.length === 1 ? '' : 's'} ({jsonlValidItems.length} valid)
                  </strong>
                </>
              )}
            </span>
            {defaultKind && <span className="muted mono">default kind: {defaultKind}</span>}
          </div>

          {jsonlInvalidRows.length > 0 && (
            <div style={{ marginTop: 8, maxHeight: 110, overflowY: 'auto', fontSize: 11.5, color: 'var(--danger)' }}>
              {jsonlInvalidRows.slice(0, 8).map((r) => (
                <div key={r.line} className="mono">
                  Line {r.line}: {r.error}
                </div>
              ))}
              {jsonlInvalidRows.length > 8 && <div>…and {jsonlInvalidRows.length - 8} more errors</div>}
            </div>
          )}
        </div>
      )}

      {/* Per-item rejection diagnostics */}
      {rejectedItems.length > 0 && (
        <div className="code-box" style={{ marginTop: 10, maxHeight: 150 }}>
          <div className="muted" style={{ marginBottom: 4, fontSize: 11 }}>
            Rejected items ({totalRejectedSeen} total{totalRejectedSeen > rejectedItems.length ? `, showing first ${rejectedItems.length}` : ''}):
          </div>
          {rejectedItems.map((it) => (
            <div key={it.ordinal}>
              Item #{it.ordinal}: {it.status}
              {it.rejection ? ` — ${it.rejection}` : ''}
            </div>
          ))}
        </div>
      )}
    </Drawer>
  );
};
