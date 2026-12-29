import { describe, expect, it } from 'vitest';
import { StreamingCsvParser, detectFormat } from './csvParser';

describe('StreamingCsvParser', () => {
  it('parses UTF-8 BOM, CRLF/LF/CR, escaped quotes, and embedded newlines across arbitrary chunk splits', () => {
    const input = '\uFEFFid,title,note\r\n1,"Hello, ""World""","line1\nline2"\n2,plain,tail\r3,"a\r\nb",end';
    // Feed 3 bytes at a time to stress state transitions across chunk boundaries
    const parser = new StreamingCsvParser(',');
    const rows: string[][] = [];
    for (let i = 0; i < input.length; i += 3) {
      rows.push(...parser.feed(input.slice(i, i + 3)));
    }
    rows.push(...parser.finish());
    expect(rows).toEqual([
      ['id', 'title', 'note'],
      ['1', 'Hello, "World"', 'line1\nline2'],
      ['2', 'plain', 'tail'],
      ['3', 'a\r\nb', 'end'],
    ]);
  });

  it('supports TSV delimiter and skips blank lines', () => {
    const parser = new StreamingCsvParser('\t');
    const rows = [...parser.feed('a\tb\n\n1\t2\n'), ...parser.finish()];
    expect(rows).toEqual([
      ['a', 'b'],
      ['1', '2'],
    ]);
  });

  it('throws on unterminated quoted field at EOF', () => {
    const parser = new StreamingCsvParser(',');
    parser.feed('a,"unterminated');
    expect(() => parser.finish()).toThrow(/Unterminated quoted field/);
  });
});

describe('detectFormat', () => {
  it('detects format from override, extension, and content sniffing', () => {
    expect(detectFormat('a.csv', '{}', 'jsonl')).toBe('jsonl');
    expect(detectFormat('data.tsv', '', 'auto')).toBe('tsv');
    expect(detectFormat('data.csv', '', 'auto')).toBe('csv');
    expect(detectFormat('data.ndjson', '', 'auto')).toBe('jsonl');
    expect(detectFormat(null, '{"k":1}\n', 'auto')).toBe('jsonl');
    expect(detectFormat(null, 'a\tb\n1\t2\n', 'auto')).toBe('tsv');
    expect(detectFormat(null, 'a,b\n1,2\n', 'auto')).toBe('csv');
  });
});
