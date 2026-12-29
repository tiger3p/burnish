export class ApiError extends Error {
  status: number;
  code: string;
  path?: string;
  detail?: string;

  constructor(status: number, code: string, detail?: string, path?: string) {
    super(detail ? `${code}: ${detail}` : code);
    this.status = status;
    this.code = code;
    this.detail = detail;
    this.path = path;
  }
}

const U64_MAX = 18446744073709551615n;
const I64_MIN = -9223372036854775808n;
const I64_MAX = 9223372036854775807n;
const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);

export function parseExactInt64(raw: string, kind: 'u64' | 'i64'): bigint | null {
  const s = raw.trim();
  if (kind === 'u64') {
    if (!/^\d+$/.test(s)) return null;
    const v = BigInt(s);
    return v >= 0n && v <= U64_MAX ? v : null;
  }
  if (!/^-?\d+$/.test(s)) return null;
  const v = BigInt(s);
  return v >= I64_MIN && v <= I64_MAX ? v : null;
}

export function stringifyJsonLossless(value: unknown, space = 0): string {
  const indent = space > 0 ? ' '.repeat(space) : '';
  const render = (val: unknown, depth: number): string | undefined => {
    if (val === null) return 'null';
    if (typeof val === 'bigint') return val.toString();
    if (typeof val !== 'object') return JSON.stringify(val);
    if (Array.isArray(val)) {
      if (val.length === 0) return '[]';
      const pad = indent ? '\n' + indent.repeat(depth + 1) : '';
      const closePad = indent ? '\n' + indent.repeat(depth) : '';
      const items = val.map((item) => render(item, depth + 1) ?? 'null');
      return `[${pad}${items.join(indent ? ',' + pad : ',')}${closePad}]`;
    }
    const entries: string[] = [];
    for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
      const rendered = render(v, depth + 1);
      if (rendered !== undefined) {
        entries.push(`${JSON.stringify(k)}:${indent ? ' ' : ''}${rendered}`);
      }
    }
    if (entries.length === 0) return '{}';
    const pad = indent ? '\n' + indent.repeat(depth + 1) : '';
    const closePad = indent ? '\n' + indent.repeat(depth) : '';
    return `{${pad}${entries.join(indent ? ',' + pad : ',')}${closePad}}`;
  };
  return render(value, 0) ?? 'null';
}

function skipJsonString(s: string, start: number): number {
  let i = start + 1;
  while (i < s.length) {
    const ch = s.charCodeAt(i);
    if (ch === 92) { // '\\'
      i += 2;
    } else if (ch === 34) { // '"'
      return i + 1;
    } else {
      i += 1;
    }
  }
  return s.length;
}

function skipJsonValue(s: string, start: number): number {
  let i = start;
  while (i < s.length && /\s/.test(s[i])) i += 1;
  if (i >= s.length) return i;
  const ch = s[i];
  if (ch === '"') return skipJsonString(s, i);
  if (ch === '{' || ch === '[') {
    let depth = 0;
    while (i < s.length) {
      const c = s[i];
      if (c === '"') {
        i = skipJsonString(s, i);
        continue;
      }
      if (c === '{' || c === '[') depth += 1;
      else if (c === '}' || c === ']') {
        depth -= 1;
        if (depth === 0) return i + 1;
      }
      i += 1;
    }
    return s.length;
  }
  while (i < s.length && !/[\s,}\]]/.test(s[i])) i += 1;
  return i;
}

/** Extract the verbatim raw JSON slice of a top-level object property without IEEE-754 parsing. */
export function extractRawJsonProperty(jsonText: string, propName: string): string | null {
  let i = 0;
  while (i < jsonText.length && /\s/.test(jsonText[i])) i += 1;
  if (jsonText[i] !== '{') return null;
  i += 1;
  while (i < jsonText.length) {
    while (i < jsonText.length && /[\s,]/.test(jsonText[i])) i += 1;
    if (i >= jsonText.length || jsonText[i] === '}') return null;
    if (jsonText[i] !== '"') return null;
    const keyEnd = skipJsonString(jsonText, i);
    let key: string;
    try {
      key = JSON.parse(jsonText.slice(i, keyEnd)) as string;
    } catch {
      return null;
    }
    i = keyEnd;
    while (i < jsonText.length && /\s/.test(jsonText[i])) i += 1;
    if (jsonText[i] !== ':') return null;
    i += 1;
    while (i < jsonText.length && /\s/.test(jsonText[i])) i += 1;
    const valEnd = skipJsonValue(jsonText, i);
    if (key === propName) return jsonText.slice(i, valEnd).trim();
    i = valEnd;
  }
  return null;
}

/** Return true if a raw JSON snippet contains any integer literal outside JS safe integer precision. */
export function hasUnsafeIntegerToken(jsonText: string): boolean {
  let i = 0;
  while (i < jsonText.length) {
    const ch = jsonText[i];
    if (ch === '"') {
      i = skipJsonString(jsonText, i);
      continue;
    }
    if ((ch === '-' && i + 1 < jsonText.length && jsonText[i + 1] >= '0' && jsonText[i + 1] <= '9') || (ch >= '0' && ch <= '9')) {
      const start = i;
      i += 1;
      let isFloat = false;
      while (i < jsonText.length && /[0-9.eE+-]/.test(jsonText[i])) {
        if (jsonText[i] === '.' || jsonText[i] === 'e' || jsonText[i] === 'E') isFloat = true;
        i += 1;
      }
      if (!isFloat) {
        const tok = jsonText.slice(start, i);
        if (tok.length >= 16) {
          try {
            const v = BigInt(tok);
            if (v > MAX_SAFE_BIGINT || v < -MAX_SAFE_BIGINT) return true;
          } catch {
            // ignore non-integer token
          }
        }
      }
      continue;
    }
    i += 1;
  }
  return false;
}

/**
 * RFC 8259 JSON parser preserving exact 64-bit integer literals outside JS `Number.MAX_SAFE_INTEGER`
 * as `bigint` so round-tripping through `stringifyJsonLossless` never suffers IEEE-754 rounding.
 * Fast-paths straight to native `JSON.parse` when no unsafe integer tokens are present.
 */
export function parseJsonLossless(jsonText: string): unknown {
  if (!hasUnsafeIntegerToken(jsonText)) return JSON.parse(jsonText);
  // Validate strict RFC 8259 syntax up front via native JSON.parse (zero syntax drift).
  JSON.parse(jsonText);
  let i = 0;
  const n = jsonText.length;

  const skipWs = () => {
    while (i < n) {
      const c = jsonText.charCodeAt(i);
      if (c === 32 || c === 9 || c === 10 || c === 13) i += 1;
      else break;
    }
  };

  const parseValue = (): unknown => {
    skipWs();
    const ch = jsonText[i];
    if (ch === '"') {
      const end = skipJsonString(jsonText, i);
      const s = JSON.parse(jsonText.slice(i, end)) as string;
      i = end;
      return s;
    }
    if (ch === '{') {
      i += 1;
      const obj: Record<string, unknown> = {};
      skipWs();
      if (jsonText[i] === '}') {
        i += 1;
        return obj;
      }
      while (i < n) {
        skipWs();
        const keyEnd = skipJsonString(jsonText, i);
        const key = JSON.parse(jsonText.slice(i, keyEnd)) as string;
        i = keyEnd;
        skipWs();
        i += 1; // ':'
        const val = parseValue();
        Object.defineProperty(obj, key, { value: val, enumerable: true, writable: true, configurable: true });
        skipWs();
        if (jsonText[i] === ',') {
          i += 1;
        } else if (jsonText[i] === '}') {
          i += 1;
          return obj;
        }
      }
      return obj;
    }
    if (ch === '[') {
      i += 1;
      const arr: unknown[] = [];
      skipWs();
      if (jsonText[i] === ']') {
        i += 1;
        return arr;
      }
      while (i < n) {
        arr.push(parseValue());
        skipWs();
        if (jsonText[i] === ',') {
          i += 1;
        } else if (jsonText[i] === ']') {
          i += 1;
          return arr;
        }
      }
      return arr;
    }
    if (ch === 't') {
      i += 4;
      return true;
    }
    if (ch === 'f') {
      i += 5;
      return false;
    }
    if (ch === 'n') {
      i += 4;
      return null;
    }
    const start = i;
    let isFloat = false;
    if (jsonText[i] === '-') i += 1;
    while (i < n && /[0-9.eE+-]/.test(jsonText[i])) {
      if (jsonText[i] === '.' || jsonText[i] === 'e' || jsonText[i] === 'E') isFloat = true;
      i += 1;
    }
    const tok = jsonText.slice(start, i);
    if (!isFloat && tok.length >= 16) {
      const bi = BigInt(tok);
      if (bi > MAX_SAFE_BIGINT || bi < -MAX_SAFE_BIGINT) return bi;
    }
    return Number(tok);
  };

  return parseValue();
}

export function formatJsonLossless(jsonText: string, space = 2): string {
  return stringifyJsonLossless(parseJsonLossless(jsonText), space);
}

let csrfToken = '';
let bearerKey = typeof sessionStorage !== 'undefined' ? (sessionStorage.getItem('burnish_api_key') ?? '') : '';
let onUnauthorized: (() => void) | null = null;

export function setUnauthorizedHandler(handler: (() => void) | null) {
  onUnauthorized = handler;
}

export function setCsrfToken(token: string) {
  csrfToken = token;
}

export function setBearerKey(key: string) {
  bearerKey = key;
  if (key) {
    sessionStorage.setItem('burnish_api_key', key);
  } else {
    sessionStorage.removeItem('burnish_api_key');
  }
}

export function getBearerKey(): string {
  return bearerKey;
}

export interface ApiRequestOptions {
  /** Parse JSON response via `parseJsonLossless` so unsafe 64-bit integers become `bigint`. */
  lossless?: boolean;
}

export function formatApiError(err: unknown, fallback = 'Request failed'): string {
  if (err instanceof ApiError) {
    return err.path ? `${err.message} (${err.path})` : err.message;
  }
  if (err instanceof Error && err.message) return err.message;
  return fallback;
}

async function apiFetchRaw(
  method: string,
  url: string,
  body?: unknown,
): Promise<{ status: number; text: string }> {
  const headers: Record<string, string> = {};
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  if (bearerKey) {
    headers['Authorization'] = `Bearer ${bearerKey}`;
  } else if (csrfToken && !['GET', 'HEAD', 'OPTIONS'].includes(method.toUpperCase())) {
    headers['X-CSRF-Token'] = csrfToken;
  }

  const resp = await fetch(url, {
    method,
    headers,
    credentials: 'same-origin',
    body: body !== undefined ? (typeof body === 'string' ? body : stringifyJsonLossless(body)) : undefined,
  });

  const text = await resp.text();
  if (!resp.ok) {
    if (resp.status === 401 && url !== '/v1/auth/login') {
      setBearerKey('');
      setCsrfToken('');
      onUnauthorized?.();
    }
    let parsed: Record<string, unknown> | null = null;
    if (text.trim().length > 0) {
      try {
        parsed = JSON.parse(text) as Record<string, unknown>;
      } catch {
        parsed = null;
      }
    }
    const errCode =
      (parsed && typeof parsed.error === 'string' && parsed.error) ||
      (parsed && typeof parsed.code === 'string' && parsed.code) ||
      `http_${resp.status}`;
    const detail =
      (parsed && typeof parsed.detail === 'string' && parsed.detail) ||
      (parsed && typeof parsed.message === 'string' && parsed.message) ||
      (parsed ? undefined : text.slice(0, 240));
    const path = parsed && typeof parsed.path === 'string' ? parsed.path : undefined;
    throw new ApiError(resp.status, errCode, detail, path);
  }
  return { status: resp.status, text };
}

export async function apiRequestWithStatus<T>(
  method: string,
  url: string,
  body?: unknown,
  options?: ApiRequestOptions,
): Promise<{ status: number; data: T }> {
  const { status, text } = await apiFetchRaw(method, url, body);
  let parsed: Record<string, unknown> | null = null;
  if (text.trim().length > 0) {
    try {
      parsed = (options?.lossless ? parseJsonLossless(text) : JSON.parse(text)) as Record<string, unknown>;
    } catch {
      parsed = null;
    }
  }
  return { status, data: (parsed ?? {}) as T };
}

export async function apiRequest<T>(
  method: string,
  url: string,
  body?: unknown,
  options?: ApiRequestOptions,
): Promise<T> {
  const { data } = await apiRequestWithStatus<T>(method, url, body, options);
  return data;
}

export async function apiRequestTextWithStatus(method: string, url: string): Promise<{ status: number; text: string }> {
  return apiFetchRaw(method, url);
}

export async function apiRequestText(method: string, url: string): Promise<string> {
  const { text } = await apiRequestTextWithStatus(method, url);
  return text;
}

export function formatBytes(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let idx = 0;
  let val = n;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val >= 100 || idx === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`;
}

export function formatTimestampNs(ns: number): string {
  if (!ns || ns <= 0) return '-';
  const ms = Math.floor(ns / 1_000_000);
  if (ms < 1_000_000_000_000) return String(ns);
  return new Date(ms).toLocaleString();
}

export function formatTimestampMs(ms: number): string {
  if (!ms || ms <= 0) return '-';
  if (ms > 1e15) return new Date(Math.floor(ms / 1_000_000)).toLocaleString();
  if (ms < 1_000_000_000_000) return String(ms);
  return new Date(ms).toLocaleString();
}
