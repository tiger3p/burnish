import assert from "node:assert/strict";
import test from "node:test";
import {
  Client,
  LeakedLeasesError,
  OutcomeUnknownError,
  BurnishError,
  BURNISH_CLIENT_ABI_VERSION,
  BurnishCompletionKind,
  BurnishOperation,
  BurnishResultKind,
  BurnishStatus,
  type NativeClientBindings,
  type NativeCompletion,
  type Ticket,
} from "./burnish_client.ts";

function makeMockFfi(opts?: { outcomeUnknownOnPut?: boolean }): {
  ffi: NativeClientBindings;
  liveRequests: Set<number>;
  liveResults: Set<number>;
} {
  let nextId = 1;
  const liveRequests = new Set<number>();
  const liveResults = new Set<number>();
  const reqKeys = new Map<number, string>();
  const resKinds = new Map<number, BurnishResultKind>();
  const resPayloads = new Map<number, string>();
  let closed = false;
  let joined = false;
  let destroyed = false;

  const ffi: NativeClientBindings = {
    abiVersion: () => BURNISH_CLIENT_ABI_VERSION,
    statusMessage: (s) => `status_${s}`,
    createClient: () => ({ status: BurnishStatus.Ok, handle: { client: 1 } }),
    awaitReady: () => (closed ? BurnishStatus.Closing : BurnishStatus.Ok),
    domainHex: () => ({ status: BurnishStatus.Ok, hex: "11".repeat(16) }),
    callCapacity: () => 8,
    statistics: () => ({
      status: BurnishStatus.Ok,
      stats: {
        prepaidCalls: 0n,
        explicitCalls: 1n,
        readyWaitNs: 1n,
        permitWaitNs: 0n,
        sentFrames: 2n,
        receivedFrames: 2n,
        sentPlaintextBytes: 128n,
        receivedPlaintextBytes: 256n,
        heapUsedBytes: 1024,
        heapLimitBytes: 1024 * 1024,
      },
    }),
    close: () => {
      closed = true;
    },
    join: () => {
      joined = true;
      return BurnishStatus.Ok;
    },
    destroy: () => {
      if (!joined || liveRequests.size > 0 || liveResults.size > 0) return BurnishStatus.LeakedLeases;
      destroyed = true;
      return BurnishStatus.Ok;
    },
    requestMutationJson: (_c, _op, _k, _id, reqKey) => {
      if (closed) return { status: BurnishStatus.Closing, handle: null };
      const id = nextId++;
      liveRequests.add(id);
      reqKeys.set(id, reqKey ?? "a".repeat(32));
      return { status: BurnishStatus.Ok, handle: id };
    },
    requestSearchJson: () => {
      if (closed) return { status: BurnishStatus.Closing, handle: null };
      const id = nextId++;
      liveRequests.add(id);
      return { status: BurnishStatus.Ok, handle: id };
    },
    requestGetEntity: () => {
      if (closed) return { status: BurnishStatus.Closing, handle: null };
      const id = nextId++;
      liveRequests.add(id);
      return { status: BurnishStatus.Ok, handle: id };
    },
    requestNextPage: () => {
      if (closed) return { status: BurnishStatus.Closing, handle: null };
      const id = nextId++;
      liveRequests.add(id);
      return { status: BurnishStatus.Ok, handle: id };
    },
    requestClosePage: () => {
      if (closed) return { status: BurnishStatus.Closing, handle: null };
      const id = nextId++;
      liveRequests.add(id);
      return { status: BurnishStatus.Ok, handle: id };
    },
    requestRoutes: () => {
      if (closed) return { status: BurnishStatus.Closing, handle: null };
      const id = nextId++;
      liveRequests.add(id);
      return { status: BurnishStatus.Ok, handle: id };
    },
    requestLookup: (_c, orig) => {
      if (closed) return { status: BurnishStatus.Closing, handle: null };
      const id = nextId++;
      liveRequests.add(id);
      const rk = reqKeys.get(orig as number);
      if (rk) reqKeys.set(id, rk);
      return { status: BurnishStatus.Ok, handle: id };
    },
    requestIngestBegin: (_c, sid) => {
      if (closed) return { status: BurnishStatus.Closing, handle: null };
      const id = nextId++;
      liveRequests.add(id);
      reqKeys.set(id, sid ?? "b".repeat(32));
      return { status: BurnishStatus.Ok, handle: id };
    },
    requestIngestAppendJson: (_c, sid) => {
      if (closed) return { status: BurnishStatus.Closing, handle: null };
      const id = nextId++;
      liveRequests.add(id);
      reqKeys.set(id, sid);
      return { status: BurnishStatus.Ok, handle: id };
    },
    requestIngestSeal: (_c, sid) => {
      if (closed) return { status: BurnishStatus.Closing, handle: null };
      const id = nextId++;
      liveRequests.add(id);
      reqKeys.set(id, sid);
      return { status: BurnishStatus.Ok, handle: id };
    },
    requestIngestGet: (_c, sid) => {
      if (closed) return { status: BurnishStatus.Closing, handle: null };
      const id = nextId++;
      liveRequests.add(id);
      reqKeys.set(id, sid);
      return { status: BurnishStatus.Ok, handle: id };
    },
    requestIngestCancel: (_c, sid) => {
      if (closed) return { status: BurnishStatus.Closing, handle: null };
      const id = nextId++;
      liveRequests.add(id);
      reqKeys.set(id, sid);
      return { status: BurnishStatus.Ok, handle: id };
    },
    requestDeleteByQueryJson: (_c, tid) => {
      if (closed) return { status: BurnishStatus.Closing, handle: null };
      const id = nextId++;
      liveRequests.add(id);
      reqKeys.set(id, tid ?? "c".repeat(32));
      return { status: BurnishStatus.Ok, handle: id };
    },
    requestUpdateByQueryJson: (_c, tid) => {
      if (closed) return { status: BurnishStatus.Closing, handle: null };
      const id = nextId++;
      liveRequests.add(id);
      reqKeys.set(id, tid ?? "d".repeat(32));
      return { status: BurnishStatus.Ok, handle: id };
    },
    requestByQueryGet: (_c, tid) => {
      if (closed) return { status: BurnishStatus.Closing, handle: null };
      const id = nextId++;
      liveRequests.add(id);
      reqKeys.set(id, tid);
      return { status: BurnishStatus.Ok, handle: id };
    },
    requestByQueryCancel: (_c, tid) => {
      if (closed) return { status: BurnishStatus.Closing, handle: null };
      const id = nextId++;
      liveRequests.add(id);
      reqKeys.set(id, tid);
      return { status: BurnishStatus.Ok, handle: id };
    },
    requestRetain: (orig) => {
      const id = nextId++;
      liveRequests.add(id);
      const rk = reqKeys.get(orig as number);
      if (rk) reqKeys.set(id, rk);
      return { status: BurnishStatus.Ok, handle: id };
    },
    requestKey: (req) => reqKeys.get(req as number) ?? null,
    requestRelease: (req) => {
      liveRequests.delete(req as number);
    },
    submit: (_c, req, _opts, onCompleted, onClosed) => {
      if (closed) return { status: BurnishStatus.Closing, consumed: false, ticket: null };
      liveRequests.delete(req as number);
      const resId = nextId++;
      liveResults.add(resId);
      resKinds.set(resId, BurnishResultKind.Routes);
      resPayloads.set(resId, JSON.stringify({ routes: [] }));
      const ticket: Ticket = { generation: new Uint8Array(16), ordinal: 7n };
      onCompleted({
        kind: BurnishCompletionKind.Result,
        resultHandle: resId,
        transportStatus: BurnishStatus.Ok,
        outcomeUnknown: false,
      });
      onClosed(ticket);
      return { status: BurnishStatus.Ok, consumed: true, ticket };
    },
    cancel: () => {},
    callSync: (_c, req) => {
      if (closed) {
        return {
          status: BurnishStatus.Closing,
          consumed: false,
          completion: {
            kind: BurnishCompletionKind.TransportError,
            resultHandle: null,
            transportStatus: BurnishStatus.Closing,
            outcomeUnknown: false,
          },
        };
      }
      liveRequests.delete(req as number);
      if (opts?.outcomeUnknownOnPut) {
        const comp: NativeCompletion = {
          kind: BurnishCompletionKind.TransportError,
          resultHandle: null,
          transportStatus: BurnishStatus.Transport,
          outcomeUnknown: true,
        };
        return { status: BurnishStatus.Ok, consumed: true, completion: comp };
      }
      const resId = nextId++;
      liveResults.add(resId);
      resKinds.set(resId, BurnishResultKind.Mutation);
      resPayloads.set(resId, JSON.stringify({ status: "applied" }));
      return {
        status: BurnishStatus.Ok,
        consumed: true,
        completion: {
          kind: BurnishCompletionKind.Result,
          resultHandle: resId,
          transportStatus: BurnishStatus.Ok,
          outcomeUnknown: false,
        },
      };
    },
    resultKind: (r) => resKinds.get(r as number) ?? BurnishResultKind.Unknown,
    resultOutcomeUnknown: () => false,
    resultToJson: (r) => ({ status: BurnishStatus.Ok, json: resPayloads.get(r as number) ?? "{}" }),
    resultRelease: (r) => {
      liveResults.delete(r as number);
    },
  };
  void destroyed;
  return { ffi, liveRequests, liveResults };
}

test("TypeScript binding preserves RequestKey, OutcomeUnknownError, async observer, ingest, closing semantics, and LeakedLeasesError", () => {
  const { ffi, liveRequests, liveResults } = makeMockFfi();
  const client = new Client(ffi, {
    host: "127.0.0.1",
    port: 9000,
    trustPemFile: "ca.pem",
    credential: "secret",
  });
  client.awaitReady();

  // Pre-send RequestKey + retain + lookup + async submit + ingest BEFORE close()
  const req = client.buildMutation(BurnishOperation.Put, "art", "k1", { fields: { title: "ts" } });
  assert.equal(req.key?.length, 32);
  const retained = req.retain();
  const res = client.callSync(req);
  assert.ok(res.result);

  const lk = client.buildLookup(retained);
  assert.equal(lk.key, retained.key);
  lk.release();

  // Async submit auto-releases result handle after observer.completed
  let sawClosed = false;
  const ticket = client.submit(client.buildRoutes(), {
    completed: (r) => assert.equal(r?.kind, BurnishResultKind.Routes),
    closed: (t) => {
      assert.equal(t.ordinal, 7n);
      sawClosed = true;
    },
  });
  assert.equal(ticket.ordinal, 7n);
  assert.ok(sawClosed);

  // Ingest builders create & release cleanly (including extended bulk fields `clear`, `reference_edits`, `ttl_ms`)
  const beg = client.buildIngestBegin(["art"]);
  assert.equal(beg.key?.length, 32);
  const extAppend = client.buildIngestAppend(beg.key!, 1n, 0n, 0n, [
    {
      op: "patch",
      kind: "art",
      key: "k1",
      fields: { title: "updated" },
      clear: ["views"],
      reference_edits: [{ field: "by_author", target: { kind: "author", key: "a1" }, present: false }],
      ttl_ms: 600000,
    },
  ]);
  assert.equal(extAppend.key, beg.key);
  extAppend.release();
  beg.release();

  // Data-lifecycle `by_query` builders & convenience methods (`ZS-319`)
  assert.equal(BurnishResultKind.ByQuery, 16);
  const ubqReq = client.buildUpdateByQuery({
    kinds: ["art"],
    query: { term: { field: "title", value: "updated" } },
    patch: { fields: { views: 42 } },
  });
  assert.equal(ubqReq.key, "d".repeat(32));
  ubqReq.release();

  const dbqReq = client.buildDeleteByQuery({ kinds: ["art"], query: "match_all" });
  assert.equal(dbqReq.key, "c".repeat(32));
  dbqReq.release();

  const gbqReq = client.buildByQueryGet("e".repeat(32), true);
  assert.equal(gbqReq.key, "e".repeat(32));
  gbqReq.release();

  const cbqReq = client.buildByQueryCancel("f".repeat(32));
  assert.equal(cbqReq.key, "f".repeat(32));
  cbqReq.release();

  assert.equal(client.updateByQuery({ kinds: ["art"], patch: { fields: { views: 1 } } }).status, "applied");
  assert.equal(client.deleteByQuery({ kinds: ["art"] }).status, "applied");
  assert.equal(client.getByQuery("e".repeat(32), { waitTerminal: true }).status, "applied");
  assert.equal(client.cancelByQuery("f".repeat(32)).status, "applied");

  // Point-GET builder creates & releases cleanly (`ZS-292`)
  const getReq = client.buildGetEntity("art", "k1", { mode: "fresh", source: ["title"] });
  assert.equal(getReq.key, null);
  getReq.release();

  // Holding `retained` + `res.result` across close/join -> destroy MUST throw LeakedLeasesError
  client.close();
  assert.throws(
    () => client.buildRoutes(),
    (err: unknown) => err instanceof BurnishError && err.status === BurnishStatus.Closing,
  );
  client.join();
  assert.throws(() => client.destroy(), LeakedLeasesError);

  // Release held leases -> destroy succeeds with 0 leaks
  retained.release();
  res.result.release();
  assert.equal(liveRequests.size, 0);
  assert.equal(liveResults.size, 0);
  client.destroy();

  // OutcomeUnknownError preserves pre-send requestKey
  const ou = makeMockFfi({ outcomeUnknownOnPut: true });
  const c2 = new Client(ou.ffi, {
    host: "127.0.0.1",
    port: 9000,
    trustPemFile: null,
    credential: "secret",
  });
  assert.throws(
    () => c2.put("art", "k1", { fields: { title: "drop" } }, { requestKey: "ts-ou-1" }),
    (err: unknown) => err instanceof OutcomeUnknownError && err.requestKey === "ts-ou-1",
  );
  c2.close();
  c2.join();
  c2.destroy();

  // Multi-seed ClientConfig validation (`ZS-288`)
  const multiClient = new Client(ffi, {
    endpoints: [
      { host: "127.0.0.1", port: 9001, serverName: "localhost" },
      { host: "127.0.0.1", port: 9002, serverName: "localhost" },
    ],
    trustPemFile: "ca.pem",
    credential: "secret",
  });
  multiClient.close();
  multiClient.join();
  multiClient.destroy();

  assert.throws(() => {
    new Client(ffi, {
      endpoints: [{ host: "127.0.0.1", port: 0 }],
      credential: "secret",
    });
  }, BurnishError);

  // Verify C ABI ResultKind enum parity (`ZS-360`: ordinals 0..36)
  assert.equal(BurnishResultKind.RotateKey, 17);
  assert.equal(BurnishResultKind.Collection, 18);
  assert.equal(BurnishResultKind.Analyze, 23);
  assert.equal(BurnishResultKind.IamAuth, 24);
  assert.equal(BurnishResultKind.IamDeleted, 32);
  assert.equal(BurnishResultKind.AdminCluster, 33);
  assert.equal(BurnishResultKind.AdminLogs, 36);
  assert.equal(Object.keys(BurnishResultKind).length, 37);
});
