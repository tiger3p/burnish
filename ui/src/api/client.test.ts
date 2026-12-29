import { describe, expect, it } from 'vitest';
import {
  extractRawJsonProperty,
  formatJsonLossless,
  hasUnsafeIntegerToken,
  parseExactInt64,
  parseJsonLossless,
  stringifyJsonLossless,
} from './client';

describe('parseExactInt64', () => {
  it('accepts boundary u64 and i64 values losslessly', () => {
    expect(parseExactInt64('0', 'u64')).toBe(0n);
    expect(parseExactInt64('18446744073709551615', 'u64')).toBe(18446744073709551615n);
    expect(parseExactInt64('18446744073709551616', 'u64')).toBeNull();
    expect(parseExactInt64('-1', 'u64')).toBeNull();

    expect(parseExactInt64('-9223372036854775808', 'i64')).toBe(-9223372036854775808n);
    expect(parseExactInt64('9223372036854775807', 'i64')).toBe(9223372036854775807n);
    expect(parseExactInt64('9223372036854775808', 'i64')).toBeNull();
    expect(parseExactInt64('-9223372036854775809', 'i64')).toBeNull();
    expect(parseExactInt64('12.34', 'i64')).toBeNull();
  });
});

describe('lossless JSON parser & serializer', () => {
  it('preserves 64-bit unsigned and signed integers beyond MAX_SAFE_INTEGER', () => {
    const raw =
      '{"u64_max":18446744073709551615,"i64_min":-9223372036854775808,"safe":42,"flt":1.5,"str":"18446744073709551615","arr":[9007199254740993,true,false,null]}';
    expect(hasUnsafeIntegerToken(raw)).toBe(true);
    const parsed = parseJsonLossless(raw) as Record<string, unknown>;
    expect(parsed.u64_max).toBe(18446744073709551615n);
    expect(parsed.i64_min).toBe(-9223372036854775808n);
    expect(parsed.safe).toBe(42);
    expect(parsed.flt).toBe(1.5);
    expect(parsed.str).toBe('18446744073709551615');
    expect(parsed.arr).toEqual([9007199254740993n, true, false, null]);
    expect(stringifyJsonLossless(parsed)).toBe(raw);
  });

  it('ignores large integers inside JSON string literals', () => {
    const raw = '{"msg":"id is 18446744073709551615 \\"quoted\\"","n":9007199254740991}';
    expect(hasUnsafeIntegerToken(raw)).toBe(false);
    expect(parseJsonLossless(raw)).toEqual({
      msg: 'id is 18446744073709551615 "quoted"',
      n: 9007199254740991,
    });
  });

  it('rejects malformed JSON strictly', () => {
    expect(() => parseJsonLossless('{"a": 18446744073709551615,}')).toThrow();
    expect(() => parseJsonLossless('{"a": 18446744073709551615')).toThrow();
  });

  it('formats lossless JSON with indentation without rounding', () => {
    const pretty = formatJsonLossless('{"id":18446744073709551615,"nested":{"k":9007199254740993}}', 2);
    expect(pretty).toContain('18446744073709551615');
    expect(pretty).toContain('9007199254740993');
  });

  it('extracts verbatim top-level properties without IEEE-754 parsing', () => {
    const raw = '{"a": {"nested": [1, 2]}, "big": 18446744073709551615, "tail": "ok"}';
    expect(extractRawJsonProperty(raw, 'big')).toBe('18446744073709551615');
    expect(extractRawJsonProperty(raw, 'a')).toBe('{"nested": [1, 2]}');
    expect(extractRawJsonProperty(raw, 'missing')).toBeNull();
  });
});
