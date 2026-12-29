/**
 * Thin TypeScript binding over `libburnish_client` C ABI (`ZS-268`).
 *
 * Delegates native TLS framing, route cache, receive-credit backpressure,
 * `auto_reobserve`, `RequestKey`, and `outcome_unknown` directly to the shared
 * Zig native SDK library via any FFI backend (`bun:ffi`, `koffi`, or Node-API).
 */

export const BURNISH_CLIENT_ABI_VERSION = 1 as const;

export const BurnishStatus = {
  Ok: 0,
  InvalidArg: 1,
  OutOfMemory: 2,
  NotReady: 3,
  Closing: 4,
  ActiveCallLimit: 5,
  InputTooLarge: 6,
  InvalidJson: 7,
  InvalidDsl: 8,
  OutcomeUnknown: 9,
  DeadlineExceeded: 10,
  Transport: 11,
  SelfJoin: 12,
  LeakedLeases: 13,
  Internal: 14,
} as const;
export type BurnishStatus = (typeof BurnishStatus)[keyof typeof BurnishStatus];

export const BurnishOperation = {
  Put: 1,
  Patch: 2,
  Delete: 3,
} as const;
export type BurnishOperation = (typeof BurnishOperation)[keyof typeof BurnishOperation];

export const BurnishExistence = {
  Any: 0,
  Missing: 1,
  Present: 2,
} as const;
export type BurnishExistence = (typeof BurnishExistence)[keyof typeof BurnishExistence];

export const BurnishCompletionKind = {
  Result: 1,
  TransportError: 2,
} as const;
export type BurnishCompletionKind = (typeof BurnishCompletionKind)[keyof typeof BurnishCompletionKind];

export const BurnishResultKind = {
  Unknown: 0,
  Mutation: 1,
  Lookup: 2,
  Search: 3,
  PageClosed: 4,
  Routes: 5,
  Ingest: 6,
  Failure: 7,
  Entity: 8,
  Schema: 9,
  Layout: 10,
  Membership: 11,
  Owner: 12,
  Backup: 13,
  VerifyBackup: 14,
  Restore: 15,
  ByQuery: 16,
  RotateKey: 17,
  Collection: 18,
  Collections: 19,
  CollectionGet: 20,
  CollectionUpdate: 21,
  CollectionDrop: 22,
  Analyze: 23,
  IamAuth: 24,
  IamPrincipal: 25,
  IamRoles: 26,
  IamRole: 27,
  IamUsers: 28,
  IamUser: 29,
  IamApiKeys: 30,
  IamApiKeyCreated: 31,
  IamDeleted: 32,
  AdminCluster: 33,
  AdminJobs: 34,
  AdminBackups: 35,
  AdminLogs: 36,
} as const;
export type BurnishResultKind = (typeof BurnishResultKind)[keyof typeof BurnishResultKind];

export interface EndpointConfig {
  host: string;
  port: number;
  serverName?: string;
}

export interface ClientConfig {
  host?: string;
  port?: number;
  /** Optional multi-seed bootstrap list (`ZS-288`). When non-empty, supersedes `host`/`port`. */
  endpoints?: EndpointConfig[];
  credential: string;
  trustPemFile?: string | null;
  serverName?: string;
  expectedDomainHex?: string;
  expectedClient?: string;
  heapBytes?: number;
  activeCalls?: number;
  connections?: number;
  frameBytes?: number;
  workerCount?: number;
  handshakeNs?: bigint;
  drainNs?: bigint;
  certificateBytes?: number;
  defaultInputLimit?: number;
  defaultResponseBytes?: number;
  defaultDeadlineNs?: bigint;
}

export interface MutationConditions {
  existence?: BurnishExistence;
  revisionHex?: string;
  incarnationHex?: string;
  schemaConstraintHex?: string;
}

export interface CallOptions {
  responseBytes?: number;
  deadlineNs?: bigint;
  autoReobserve?: boolean;
}

export interface Ticket {
  generation: Uint8Array;
  ordinal: bigint;
}

export interface Statistics {
  prepaidCalls: bigint;
  explicitCalls: bigint;
  readyWaitNs: bigint;
  permitWaitNs: bigint;
  sentFrames: bigint;
  receivedFrames: bigint;
  sentPlaintextBytes: bigint;
  receivedPlaintextBytes: bigint;
  heapUsedBytes: number;
  heapLimitBytes: number;
}

export interface NativeCompletion {
  kind: BurnishCompletionKind;
  resultHandle: unknown | null;
  transportStatus: BurnishStatus;
  outcomeUnknown: boolean;
}

/**
 * Minimal runtime-agnostic FFI surface matching `include/burnish_client.h`.
 * Implement with `koffi` (Node.js) or `bun:ffi` (Bun).
 */
export interface NativeClientBindings {
  abiVersion(): number;
  statusMessage(status: BurnishStatus): string;
  createClient(config: ClientConfig): { status: BurnishStatus; handle: unknown | null };
  awaitReady(client: unknown): BurnishStatus;
  domainHex(client: unknown): { status: BurnishStatus; hex: string };
  callCapacity(client: unknown): number;
  statistics(client: unknown): { status: BurnishStatus; stats: Statistics };
  close(client: unknown): void;
  join(client: unknown): BurnishStatus;
  destroy(client: unknown): BurnishStatus;

  requestMutationJson(
    client: unknown,
    op: BurnishOperation,
    kind: string,
    key: string,
    requestKey: string | null,
    cond: MutationConditions | null,
    bodyJson: string | null,
  ): { status: BurnishStatus; handle: unknown | null };
  requestSearchJson(client: unknown, dslJson: string): { status: BurnishStatus; handle: unknown | null };
  requestGetEntity(
    client: unknown,
    kind: string,
    key: string,
    optionsJson: string | null,
  ): { status: BurnishStatus; handle: unknown | null };
  requestNextPage(client: unknown, cursorHex: string, sequence: bigint, size: bigint): { status: BurnishStatus; handle: unknown | null };
  requestClosePage(client: unknown, cursorHex: string): { status: BurnishStatus; handle: unknown | null };
  requestRoutes(client: unknown): { status: BurnishStatus; handle: unknown | null };
  requestLookup(client: unknown, origReq: unknown): { status: BurnishStatus; handle: unknown | null };
  requestIngestBegin(client: unknown, sessionIdHex: string | null, kinds: readonly string[]): { status: BurnishStatus; handle: unknown | null };
  requestIngestAppendJson(
    client: unknown,
    sessionIdHex: string,
    epoch: bigint,
    page: bigint,
    first: bigint,
    itemsJson: string,
  ): { status: BurnishStatus; handle: unknown | null };
  requestIngestSeal(
    client: unknown,
    sessionIdHex: string,
    epoch: bigint,
    pages: bigint,
    items: bigint,
    digestHex: string,
  ): { status: BurnishStatus; handle: unknown | null };
  requestIngestGet(
    client: unknown,
    sessionIdHex: string,
    fromOrdinal: bigint,
    waitForTerminal: bigint | null,
  ): { status: BurnishStatus; handle: unknown | null };
  requestIngestCancel(client: unknown, sessionIdHex: string, epoch: bigint): { status: BurnishStatus; handle: unknown | null };
  requestDeleteByQueryJson(
    client: unknown,
    taskIdHex: string | null,
    bodyJson: string,
  ): { status: BurnishStatus; handle: unknown | null };
  requestUpdateByQueryJson(
    client: unknown,
    taskIdHex: string | null,
    bodyJson: string,
  ): { status: BurnishStatus; handle: unknown | null };
  requestByQueryGet(
    client: unknown,
    taskIdHex: string,
    waitTerminal: boolean,
  ): { status: BurnishStatus; handle: unknown | null };
  requestByQueryCancel(
    client: unknown,
    taskIdHex: string,
  ): { status: BurnishStatus; handle: unknown | null };
  requestRetain(req: unknown): { status: BurnishStatus; handle: unknown | null };
  requestKey(req: unknown): string | null;
  requestRelease(req: unknown): void;

  submit(
    client: unknown,
    req: unknown,
    options: CallOptions | null,
    onCompleted: (completion: NativeCompletion) => void,
    onClosed: (ticket: Ticket) => void,
  ): { status: BurnishStatus; consumed: boolean; ticket: Ticket | null };
  cancel(client: unknown, ticket: Ticket): void;
  callSync(
    client: unknown,
    req: unknown,
    options: CallOptions | null,
  ): { status: BurnishStatus; consumed: boolean; completion: NativeCompletion };

  resultKind(result: unknown): BurnishResultKind;
  resultOutcomeUnknown(result: unknown): boolean;
  resultToJson(result: unknown, requestKey?: string | null, domainHex?: string | null): { status: BurnishStatus; json: string };
  resultRelease(result: unknown): void;
}

export class BurnishError extends Error {
  readonly status: BurnishStatus;
  readonly payload?: Record<string, unknown>;

  constructor(
    status: BurnishStatus,
    message: string,
    payload?: Record<string, unknown>,
  ) {
    super(`Burnish error (${status}): ${message}`);
    this.name = "BurnishError";
    this.status = status;
    this.payload = payload;
  }
}

export class OutcomeUnknownError extends BurnishError {
  readonly requestKey: string | null;

  constructor(
    status: BurnishStatus,
    message: string,
    requestKey: string | null = null,
    payload?: Record<string, unknown>,
  ) {
    super(status, message, payload);
    this.name = "OutcomeUnknownError";
    this.requestKey = requestKey;
  }
}

export class LeakedLeasesError extends BurnishError {
  constructor(message: string) {
    super(BurnishStatus.LeakedLeases, message);
    this.name = "LeakedLeasesError";
  }
}

function checkStatus(ffi: NativeClientBindings, status: BurnishStatus): void {
  if (status === BurnishStatus.Ok) return;
  const msg = ffi.statusMessage(status);
  if (status === BurnishStatus.LeakedLeases) throw new LeakedLeasesError(msg);
  if (status === BurnishStatus.OutcomeUnknown) throw new OutcomeUnknownError(status, msg);
  throw new BurnishError(status, msg);
}

export class Request {
  private readonly ffi: NativeClientBindings;
  private handle: unknown | null;

  constructor(ffi: NativeClientBindings, handle: unknown) {
    this.ffi = ffi;
    this.handle = handle;
  }

  get key(): string | null {
    return this.handle ? this.ffi.requestKey(this.handle) : null;
  }

  /** @internal */
  takeRaw(): unknown {
    if (!this.handle) throw new BurnishError(BurnishStatus.InvalidArg, "request already released or consumed");
    return this.handle;
  }

  /** @internal */
  markConsumed(): void {
    this.handle = null;
  }

  retain(): Request {
    const raw = this.takeRaw();
    const res = this.ffi.requestRetain(raw);
    checkStatus(this.ffi, res.status);
    return new Request(this.ffi, res.handle!);
  }

  release(): void {
    if (this.handle) {
      const h = this.handle;
      this.handle = null;
      this.ffi.requestRelease(h);
    }
  }

  [Symbol.dispose](): void {
    this.release();
  }
}

export class Result {
  private readonly ffi: NativeClientBindings;
  private handle: unknown | null;

  constructor(ffi: NativeClientBindings, handle: unknown) {
    this.ffi = ffi;
    this.handle = handle;
  }

  get kind(): BurnishResultKind {
    return this.handle ? this.ffi.resultKind(this.handle) : BurnishResultKind.Unknown;
  }

  get outcomeUnknown(): boolean {
    return this.handle ? this.ffi.resultOutcomeUnknown(this.handle) : false;
  }

  toJson<T = Record<string, unknown>>(requestKey?: string | null, domainHex?: string | null): T {
    if (!this.handle) throw new BurnishError(BurnishStatus.InvalidArg, "result already released");
    const out = this.ffi.resultToJson(this.handle, requestKey ?? null, domainHex ?? null);
    checkStatus(this.ffi, out.status);
    return JSON.parse(out.json) as T;
  }

  release(): void {
    if (this.handle) {
      const h = this.handle;
      this.handle = null;
      this.ffi.resultRelease(h);
    }
  }

  [Symbol.dispose](): void {
    this.release();
  }
}

export class Client {
  private readonly ffi: NativeClientBindings;
  private handle: unknown | null;

  constructor(ffi: NativeClientBindings, config: ClientConfig) {
    this.ffi = ffi;
    const ver = ffi.abiVersion();
    if (ver !== BURNISH_CLIENT_ABI_VERSION) {
      throw new Error(`libburnish_client ABI mismatch: expected ${BURNISH_CLIENT_ABI_VERSION}, got ${ver}`);
    }
    const hasEndpoints = Array.isArray(config.endpoints) && config.endpoints.length > 0;
    if (hasEndpoints) {
      for (const ep of config.endpoints!) {
        if (!ep.host || !Number.isInteger(ep.port) || ep.port <= 0 || ep.port > 65535) {
          throw new BurnishError(BurnishStatus.InvalidArg, "invalid endpoint in endpoints list");
        }
      }
    } else if (!config.host || !Number.isInteger(config.port) || config.port! <= 0 || config.port! > 65535) {
      throw new BurnishError(BurnishStatus.InvalidArg, "host and port (or non-empty endpoints) are required");
    }
    const created = ffi.createClient(config);
    checkStatus(ffi, created.status);
    this.handle = created.handle!;
  }

  private requireHandle(): unknown {
    if (!this.handle) throw new BurnishError(BurnishStatus.Closing, "client already destroyed");
    return this.handle;
  }

  awaitReady(): void {
    checkStatus(this.ffi, this.ffi.awaitReady(this.requireHandle()));
  }

  domainHex(): string {
    const out = this.ffi.domainHex(this.requireHandle());
    checkStatus(this.ffi, out.status);
    return out.hex;
  }

  callCapacity(): number {
    return this.ffi.callCapacity(this.requireHandle());
  }

  statistics(): Statistics {
    const out = this.ffi.statistics(this.requireHandle());
    checkStatus(this.ffi, out.status);
    return out.stats;
  }

  close(): void {
    if (this.handle) this.ffi.close(this.handle);
  }

  join(): void {
    if (this.handle) checkStatus(this.ffi, this.ffi.join(this.handle));
  }

  destroy(): void {
    if (!this.handle) return;
    const status = this.ffi.destroy(this.handle);
    if (status === BurnishStatus.Ok) {
      this.handle = null;
      return;
    }
    checkStatus(this.ffi, status);
  }

  [Symbol.dispose](): void {
    this.close();
    this.join();
    this.destroy();
  }

  buildMutation(
    op: BurnishOperation,
    kind: string,
    key: string,
    body?: Record<string, unknown> | null,
    options?: { requestKey?: string; cond?: MutationConditions },
  ): Request {
    const out = this.ffi.requestMutationJson(
      this.requireHandle(),
      op,
      kind,
      key,
      options?.requestKey ?? null,
      options?.cond ?? null,
      body !== undefined && body !== null ? JSON.stringify(body) : null,
    );
    checkStatus(this.ffi, out.status);
    return new Request(this.ffi, out.handle!);
  }

  buildSearch(dsl: Record<string, unknown>): Request {
    const out = this.ffi.requestSearchJson(this.requireHandle(), JSON.stringify(dsl));
    checkStatus(this.ffi, out.status);
    return new Request(this.ffi, out.handle!);
  }

  buildGetEntity(kind: string, key: string, options?: Record<string, unknown> | null): Request {
    const out = this.ffi.requestGetEntity(
      this.requireHandle(),
      kind,
      key,
      options !== undefined && options !== null ? JSON.stringify(options) : null,
    );
    checkStatus(this.ffi, out.status);
    return new Request(this.ffi, out.handle!);
  }

  buildNextPage(cursorHex: string, sequence: bigint, size: bigint): Request {
    const out = this.ffi.requestNextPage(this.requireHandle(), cursorHex, sequence, size);
    checkStatus(this.ffi, out.status);
    return new Request(this.ffi, out.handle!);
  }

  buildClosePage(cursorHex: string): Request {
    const out = this.ffi.requestClosePage(this.requireHandle(), cursorHex);
    checkStatus(this.ffi, out.status);
    return new Request(this.ffi, out.handle!);
  }

  buildRoutes(): Request {
    const out = this.ffi.requestRoutes(this.requireHandle());
    checkStatus(this.ffi, out.status);
    return new Request(this.ffi, out.handle!);
  }

  buildLookup(original: Request): Request {
    const out = this.ffi.requestLookup(this.requireHandle(), original.takeRaw());
    checkStatus(this.ffi, out.status);
    return new Request(this.ffi, out.handle!);
  }

  buildIngestBegin(kinds: readonly string[], sessionIdHex?: string): Request {
    const out = this.ffi.requestIngestBegin(this.requireHandle(), sessionIdHex ?? null, kinds);
    checkStatus(this.ffi, out.status);
    return new Request(this.ffi, out.handle!);
  }

  buildIngestAppend(
    sessionIdHex: string,
    epoch: bigint,
    page: bigint,
    first: bigint,
    items: readonly Record<string, unknown>[],
  ): Request {
    const out = this.ffi.requestIngestAppendJson(this.requireHandle(), sessionIdHex, epoch, page, first, JSON.stringify(items));
    checkStatus(this.ffi, out.status);
    return new Request(this.ffi, out.handle!);
  }

  buildIngestSeal(sessionIdHex: string, epoch: bigint, pages: bigint, items: bigint, digestHex: string): Request {
    const out = this.ffi.requestIngestSeal(this.requireHandle(), sessionIdHex, epoch, pages, items, digestHex);
    checkStatus(this.ffi, out.status);
    return new Request(this.ffi, out.handle!);
  }

  buildIngestGet(sessionIdHex: string, fromOrdinal = 0n, waitForTerminal: bigint | null = null): Request {
    const out = this.ffi.requestIngestGet(this.requireHandle(), sessionIdHex, fromOrdinal, waitForTerminal);
    checkStatus(this.ffi, out.status);
    return new Request(this.ffi, out.handle!);
  }

  buildIngestCancel(sessionIdHex: string, epoch: bigint): Request {
    const out = this.ffi.requestIngestCancel(this.requireHandle(), sessionIdHex, epoch);
    checkStatus(this.ffi, out.status);
    return new Request(this.ffi, out.handle!);
  }

  buildDeleteByQuery(body: Record<string, unknown>, taskIdHex?: string): Request {
    const out = this.ffi.requestDeleteByQueryJson(this.requireHandle(), taskIdHex ?? null, JSON.stringify(body));
    checkStatus(this.ffi, out.status);
    return new Request(this.ffi, out.handle!);
  }

  buildUpdateByQuery(body: Record<string, unknown>, taskIdHex?: string): Request {
    const out = this.ffi.requestUpdateByQueryJson(this.requireHandle(), taskIdHex ?? null, JSON.stringify(body));
    checkStatus(this.ffi, out.status);
    return new Request(this.ffi, out.handle!);
  }

  buildByQueryGet(taskIdHex: string, waitTerminal = false): Request {
    const out = this.ffi.requestByQueryGet(this.requireHandle(), taskIdHex, waitTerminal);
    checkStatus(this.ffi, out.status);
    return new Request(this.ffi, out.handle!);
  }

  buildByQueryCancel(taskIdHex: string): Request {
    const out = this.ffi.requestByQueryCancel(this.requireHandle(), taskIdHex);
    checkStatus(this.ffi, out.status);
    return new Request(this.ffi, out.handle!);
  }

  callSync(req: Request, options?: CallOptions): { result: Result | null; outcomeUnknown: boolean; transportStatus: BurnishStatus } {
    const raw = req.takeRaw();
    const out = this.ffi.callSync(this.requireHandle(), raw, options ?? null);
    if (out.consumed) req.markConsumed();
    checkStatus(this.ffi, out.status);
    if (out.completion.kind === BurnishCompletionKind.Result && out.completion.resultHandle) {
      return {
        result: new Result(this.ffi, out.completion.resultHandle),
        outcomeUnknown: out.completion.outcomeUnknown,
        transportStatus: BurnishStatus.Ok,
      };
    }
    return {
      result: null,
      outcomeUnknown: out.completion.outcomeUnknown,
      transportStatus: out.completion.transportStatus,
    };
  }

  submit(
    req: Request,
    observer: {
      completed: (result: Result | null, outcomeUnknown: boolean, transportStatus: BurnishStatus) => void;
      closed: (ticket: Ticket) => void;
    },
    options?: CallOptions,
  ): Ticket {
    const raw = req.takeRaw();
    const out = this.ffi.submit(
      this.requireHandle(),
      raw,
      options ?? null,
      (comp) => {
        const res =
          comp.kind === BurnishCompletionKind.Result && comp.resultHandle
            ? new Result(this.ffi, comp.resultHandle)
            : null;
        try {
          observer.completed(res, comp.outcomeUnknown, comp.transportStatus);
        } finally {
          res?.release();
        }
      },
      observer.closed,
    );
    if (out.consumed) req.markConsumed();
    checkStatus(this.ffi, out.status);
    return out.ticket!;
  }

  cancel(ticket: Ticket): void {
    if (this.handle) this.ffi.cancel(this.handle, ticket);
  }

  callJson<T = Record<string, unknown>>(req: Request, options?: CallOptions): T {
    const reqKey = req.key;
    try {
      const { result, outcomeUnknown, transportStatus } = this.callSync(req, options);
      if (!result) {
        const msg = this.ffi.statusMessage(transportStatus);
        if (outcomeUnknown) throw new OutcomeUnknownError(transportStatus, msg, reqKey);
        throw new BurnishError(transportStatus, msg);
      }
      try {
        const domHex = result.kind === BurnishResultKind.Ingest ? this.domainHex() : null;
        const payload = result.toJson<Record<string, unknown>>(reqKey, domHex);
        if (result.kind === BurnishResultKind.Failure) {
          const code = typeof payload.code === "string" ? payload.code : "failure";
          if (result.outcomeUnknown) {
            throw new OutcomeUnknownError(BurnishStatus.OutcomeUnknown, code, reqKey, payload);
          }
          throw new BurnishError(BurnishStatus.Internal, code, payload);
        }
        return payload as T;
      } finally {
        result.release();
      }
    } finally {
      req.release();
    }
  }

  put<T = Record<string, unknown>>(
    kind: string,
    key: string,
    body: Record<string, unknown>,
    options?: { requestKey?: string; cond?: MutationConditions; call?: CallOptions },
  ): T {
    return this.callJson<T>(this.buildMutation(BurnishOperation.Put, kind, key, body, options), options?.call);
  }

  patch<T = Record<string, unknown>>(
    kind: string,
    key: string,
    body: Record<string, unknown>,
    options?: { requestKey?: string; cond?: MutationConditions; call?: CallOptions },
  ): T {
    return this.callJson<T>(this.buildMutation(BurnishOperation.Patch, kind, key, body, options), options?.call);
  }

  delete<T = Record<string, unknown>>(
    kind: string,
    key: string,
    options?: { requestKey?: string; cond?: MutationConditions; call?: CallOptions },
  ): T {
    return this.callJson<T>(this.buildMutation(BurnishOperation.Delete, kind, key, null, options), options?.call);
  }

  search<T = Record<string, unknown>>(dsl: Record<string, unknown>, call?: CallOptions): T {
    return this.callJson<T>(this.buildSearch(dsl), call);
  }

  getEntity<T = Record<string, unknown>>(
    kind: string,
    key: string,
    options?: Record<string, unknown> | null,
    call?: CallOptions,
  ): T {
    return this.callJson<T>(this.buildGetEntity(kind, key, options), call);
  }

  nextPage<T = Record<string, unknown>>(cursorHex: string, sequence: bigint, size: bigint): T {
    return this.callJson<T>(this.buildNextPage(cursorHex, sequence, size));
  }

  closePage<T = Record<string, unknown>>(cursorHex: string): T {
    return this.callJson<T>(this.buildClosePage(cursorHex));
  }

  routes<T = Record<string, unknown>>(): T {
    return this.callJson<T>(this.buildRoutes());
  }

  deleteByQuery<T = Record<string, unknown>>(
    body: Record<string, unknown>,
    options?: { taskIdHex?: string; call?: CallOptions },
  ): T {
    return this.callJson<T>(this.buildDeleteByQuery(body, options?.taskIdHex), options?.call);
  }

  updateByQuery<T = Record<string, unknown>>(
    body: Record<string, unknown>,
    options?: { taskIdHex?: string; call?: CallOptions },
  ): T {
    return this.callJson<T>(this.buildUpdateByQuery(body, options?.taskIdHex), options?.call);
  }

  getByQuery<T = Record<string, unknown>>(
    taskIdHex: string,
    options?: { waitTerminal?: boolean; call?: CallOptions },
  ): T {
    return this.callJson<T>(this.buildByQueryGet(taskIdHex, options?.waitTerminal ?? false), options?.call);
  }

  cancelByQuery<T = Record<string, unknown>>(taskIdHex: string, call?: CallOptions): T {
    return this.callJson<T>(this.buildByQueryCancel(taskIdHex), call);
  }
}
