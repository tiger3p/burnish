export type InputFormat = 'auto' | 'jsonl' | 'csv' | 'tsv';

/**
 * Stateful RFC 4180 CSV/TSV parser supporting chunked streaming, UTF-8 BOM,
 * CRLF/LF/CR line endings, escaped double quotes (`""`), and quoted embedded newlines.
 */
export class StreamingCsvParser {
  private delimiter: string;
  private state: 'start' | 'unquoted' | 'quoted' | 'after_quote' | 'cr_pending' = 'start';
  private curField = '';
  private curRow: string[] = [];
  private strippedBom = false;

  constructor(delimiter: string) {
    this.delimiter = delimiter;
  }

  feed(chunk: string): string[][] {
    const out: string[][] = [];
    let s = chunk;
    if (!this.strippedBom && s.length > 0) {
      this.strippedBom = true;
      if (s.charCodeAt(0) === 0xfeff) s = s.slice(1);
    }
    for (let i = 0; i < s.length; i++) {
      const ch = s[i];
      if (this.state === 'cr_pending') {
        this.state = 'start';
        if (ch === '\n') continue;
      }
      if (this.state === 'start') {
        if (ch === '"') {
          this.state = 'quoted';
        } else if (ch === this.delimiter) {
          this.curRow.push(this.curField);
          this.curField = '';
        } else if (ch === '\n') {
          this.emitRow(out);
        } else if (ch === '\r') {
          this.emitRow(out);
          this.state = 'cr_pending';
        } else {
          this.curField += ch;
          this.state = 'unquoted';
        }
      } else if (this.state === 'unquoted') {
        if (ch === this.delimiter) {
          this.curRow.push(this.curField);
          this.curField = '';
          this.state = 'start';
        } else if (ch === '\n') {
          this.emitRow(out);
        } else if (ch === '\r') {
          this.emitRow(out);
          this.state = 'cr_pending';
        } else {
          this.curField += ch;
        }
      } else if (this.state === 'quoted') {
        if (ch === '"') {
          this.state = 'after_quote';
        } else {
          this.curField += ch;
        }
      } else if (this.state === 'after_quote') {
        if (ch === '"') {
          this.curField += '"';
          this.state = 'quoted';
        } else if (ch === this.delimiter) {
          this.curRow.push(this.curField);
          this.curField = '';
          this.state = 'start';
        } else if (ch === '\n') {
          this.emitRow(out);
        } else if (ch === '\r') {
          this.emitRow(out);
          this.state = 'cr_pending';
        } else {
          this.curField += '"' + ch;
          this.state = 'unquoted';
        }
      }
    }
    return out;
  }

  finish(): string[][] {
    const out: string[][] = [];
    if (this.state === 'quoted') {
      throw new Error('Unterminated quoted field in CSV/TSV input.');
    }
    if (this.curRow.length > 0 || this.curField.length > 0) {
      this.emitRow(out);
    }
    return out;
  }

  private emitRow(out: string[][]) {
    this.curRow.push(this.curField);
    this.curField = '';
    if (!(this.curRow.length === 1 && this.curRow[0].trim() === '')) {
      out.push(this.curRow);
    }
    this.curRow = [];
    this.state = 'start';
  }
}

export function detectFormat(fileName: string | null, sample: string, override: InputFormat): 'jsonl' | 'csv' | 'tsv' {
  if (override !== 'auto') return override;
  if (fileName) {
    const lower = fileName.toLowerCase();
    if (lower.endsWith('.tsv')) return 'tsv';
    if (lower.endsWith('.csv')) return 'csv';
    if (lower.endsWith('.jsonl') || lower.endsWith('.ndjson') || lower.endsWith('.json')) return 'jsonl';
  }
  const trimmed = sample.trimStart();
  if (!trimmed || trimmed.startsWith('{') || trimmed.startsWith('[')) return 'jsonl';
  const firstLine = trimmed.split(/\r?\n/, 1)[0] ?? '';
  if (firstLine.includes('\t')) return 'tsv';
  if (firstLine.includes(',')) return 'csv';
  return 'jsonl';
}
