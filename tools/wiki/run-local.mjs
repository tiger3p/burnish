// Test deployment owner. Uses the shared resource formulas and existing server;
// no wiki-specific server configuration or SDK implementation is introduced.
import { localFixture } from "../performance/fixture.mjs";
import { prepareHost } from "../performance/host-resources.mjs";
import {
  readFileSync,
  mkdirSync,
  writeFileSync,
  openSync,
  closeSync,
  statfsSync,
  existsSync,
  writeSync,
  renameSync,
  chmodSync,
} from "node:fs";
import { resolve, join } from "node:path";
import { spawn, execFileSync } from "node:child_process";
import { once } from "node:events";
import { randomBytes } from "node:crypto";
const [preparedArg, outputArg, stopArg] = process.argv.slice(2);
const appendMode = process.env.WIKI_APPEND_MODE;
if (appendMode !== undefined && !["serial", "negotiated"].includes(appendMode))
  throw Error("WIKI_APPEND_MODE must be serial or negotiated");
const deadlineSeconds = Number(process.env.WIKI_DEADLINE_SECONDS ?? 1800);
if (!Number.isSafeInteger(deadlineSeconds) || deadlineSeconds <= 0 ||
    !Number.isSafeInteger(deadlineSeconds * 1_000_000_000))
  throw Error("WIKI_DEADLINE_SECONDS must be positive whole seconds within the safe nanosecond range");
if (!preparedArg || !outputArg)
  throw Error("usage: run-local.mjs prepared deployment [stop-after-pages]");
const prepared = resolve(preparedArg),
  out = resolve(outputArg),
  meta = JSON.parse(readFileSync(join(prepared, "prepared.json")));
const serverBinary = resolve(process.env.WIKI_SERVER_BINARY ?? "zig-out/bin/burnish");
let shardsByKind;
if (process.env.WIKI_SHARDS_BY_KIND !== undefined) {
  const requested = JSON.parse(process.env.WIKI_SHARDS_BY_KIND);
  if (!requested || typeof requested !== "object" || Array.isArray(requested))
    throw Error("WIKI_SHARDS_BY_KIND requires a JSON object of kind names and shard counts");
  shardsByKind = new Map(Object.entries(requested));
  for (const [kind, count] of shardsByKind) {
    if (!meta.definitions.some((definition) => definition.kind === kind) ||
        !Number.isSafeInteger(count) || count < 1)
      throw Error(`Invalid shard count or unknown fixture kind: ${kind}`);
  }
}
mkdirSync(out, { recursive: true });
const GiB = 2 ** 30,
  MiB = 2 ** 20;
const free = statfsSync(out);
// OS and measurement output space is outside the product's declared disk
// accounts. Source bytes alone do not bound simultaneous checkpoint outputs.
const diskReserve = 2 * GiB;
const requiredDisk = diskReserve;
if (free.bavail * free.bsize < requiredDisk)
  throw Error(`Need ${requiredDisk} available bytes for this fixture`);
const configPath = join(out, "server.json"),
  clientPath = join(out, "import.json");
const bindingFile = join(out, "fixture.json");
if (existsSync(bindingFile)) {
  if (JSON.parse(readFileSync(bindingFile)).input_sha256 !== meta.input.sha256)
    throw Error("Deployment belongs to a different immutable fixture");
} else {
  if (existsSync(configPath))
    throw Error("Existing deployment lacks an immutable fixture binding");
  writeFileSync(
    bindingFile,
    JSON.stringify(
      {
        input_sha256: meta.input.sha256,
        source_manifest_sha256: meta.source_manifest_sha256,
      },
      null,
      2,
    ),
  );
}
const secretFile = join(out, "credential");
const secret = existsSync(secretFile)
  ? readFileSync(secretFile, "utf8")
  : randomBytes(24).toString("hex");
if (!existsSync(secretFile)) writeFileSync(secretFile, secret, { mode: 0o600 });
let config;
let configureHost = false;
try {
  config = JSON.parse(readFileSync(configPath, "utf8"), (_k, v, ctx) =>
    typeof v === "number" && !Number.isSafeInteger(v)
      ? JSON.rawJSON(ctx.source)
      : v,
  );
} catch (e) {
  if (e.code !== "ENOENT") throw e;
  configureHost = true;
  const inputBytes =
    2 **
    Math.ceil(Math.log2(Math.max(64 * 1024, meta.input.max_line_bytes * 2)));
  config = localFixture({
    output: out,
    shards: shardsByKind ?? 1,
    secret,
    definitions: meta.definitions,
    envelope: {
      input_bytes: inputBytes,
      // Input-page logging plus canonical source effects and terminal records.
      wal_disk_bytes: Math.max(256 * MiB, meta.input.bytes * 3),
    },
  });
  config.journal.artifact_disk_bytes = Math.max(
    config.journal.artifact_disk_bytes,
    meta.input.bytes * 3,
  );
  config.read.runtime.files.disk = Math.max(
    config.read.runtime.files.disk,
    meta.input.bytes * 3,
  );
  config.ingress.listen.ip4.port = 0;
}
// This tool owns a local single-machine deployment and declares its store
// identity explicitly.
if (shardsByKind && !configureHost) {
  for (const { kind } of meta.definitions) {
    const current = config.sources.filter((source) => source.kind === kind).length;
    if (current !== (shardsByKind.get(kind) ?? 1))
      throw Error(`Existing deployment has ${current} shards for ${kind}. Use a fresh deployment to change placement.`);
  }
}
if (process.env.WIKI_CPU_WORKERS !== undefined) {
  const workers = Number(process.env.WIKI_CPU_WORKERS);
  if (!Number.isSafeInteger(workers) || workers < 1)
    throw Error("WIKI_CPU_WORKERS must be a positive integer");
  if (config.cpu_workers !== workers) {
    config.cpu_workers = workers;
    configureHost = true;
  }
}
for (const [name, field] of [
  ["WIKI_DATA_HEAP_MIB", "data_heap_bytes"],
  ["WIKI_CONTROL_HEAP_MIB", "control_heap_bytes"],
  ["WIKI_NATIVE_HEAP_MIB", "native_heap_bytes"],
]) {
  if (process.env[name] === undefined) continue;
  const mib = Number(process.env[name]);
  if (!Number.isSafeInteger(mib) || mib < 1)
    throw Error(`${name} must be a positive integer`);
  const bytes = mib * MiB;
  if (config[field] !== bytes) {
    config[field] = bytes;
    configureHost = true;
  }
}
const ownedDisk = existsSync(config.directory)
  ? Number(execFileSync("du", ["-sk", config.directory], { encoding: "utf8" }).split(/\s+/)[0]) * 1024
  : 0;
if (configureHost) {
  await prepareHost({
    configs: [config],
    paths: [configPath + ".partial"],
    binary: serverBinary,
    limits: {
      memory_bytes: 12 * GiB,
      // Existing files already consume this deployment's reservation on resume.
      disk_bytes: free.bavail * free.bsize + ownedDisk - diskReserve,
      outside_memory_bytes: GiB,
    },
  });
  renameSync(configPath + ".partial", configPath);
}
const declaredDisk = config.journal.wal_disk_bytes +
  config.journal.artifact_disk_bytes + config.read.runtime.files.disk;
// Read-only recovery verification only needs the operational reserve, not another
// full fresh-ingest disk reservation on top of an already-populated deployment.
const readOnlyVerify = process.env.WIKI_VERIFY_VERSION !== undefined;
const remainingDisk = readOnlyVerify
  ? diskReserve
  : Math.max(0, declaredDisk - ownedDisk) + (configureHost ? 0 : diskReserve);
const launchSpace = statfsSync(out);
if (launchSpace.bavail * launchSpace.bsize < remainingDisk)
  throw Error(`Need ${remainingDisk} available bytes for declared disk accounts and operational reserve`);
const base = JSON.parse(readFileSync("examples/product/client.json"));
base.client.credential = secret;
// The fixture owns the credential mapping; use its exported field shape.
base.client.heap_bytes = Math.max(32 * MiB, config.ingress.input_bytes * 8);
base.client.expected_client = null;
const verifyVersionRaw = process.env.WIKI_VERIFY_VERSION;
let verifyVersionJson = null;
if (verifyVersionRaw !== undefined) {
  const trimmed = verifyVersionRaw.trim();
  if (!/^\d+$/.test(trimmed) || BigInt(trimmed) > (1n << 64n) - 1n)
    throw Error("WIKI_VERIFY_VERSION must be an unsigned 64-bit decimal integer (0..2^64-1)");
  verifyVersionJson = JSON.rawJSON(BigInt(trimmed).toString());
}
const importConfig = {
  client: base.client,
  input: join(prepared, "input.jsonl"),
  input_sha256: [...Buffer.from(meta.input.sha256, "hex")],
  session: "wiki-fixture",
  items: meta.input.records,
  kinds: meta.definitions.map((x) => x.kind),
  line_bytes: meta.input.max_line_bytes + 1,
  input_bytes: config.ingress.input_bytes,
  append_mode: appendMode ?? "serial",
  response_bytes: config.ingress.response_bytes,
  // Offline terminal/publication waits cover the whole fixture, including a
  // multi-gigabyte recovery. Completion notifications end the wait immediately.
  deadline_ns: deadlineSeconds * 1_000_000_000,
  checks: meta.checks,
  verify_version: verifyVersionJson,
  settle_prefix: process.env.WIKI_SETTLE_PREFIX === "1",
};

const log = openSync(join(out, "server.log"), "a");
const launchedAt = performance.now();
let readyMs = null;
let importerMs = null;
let importerCode = null;
let verifiedMs = null;
const holdAfterVerify = process.env.WIKI_HOLD_AFTER_VERIFY === "1";
// Profiling owns the pre-input gate. The server keeps its normal readiness
// and lifetime; the parent releases input only after Xcode is recording.
const profileControl = process.env.WIKI_PROFILE_CONTROL === "1";
if (profileControl && typeof process.send !== "function")
  throw Error("WIKI_PROFILE_CONTROL requires a parent IPC channel");
async function profileEvent(event, data = {}) {
  if (!profileControl) return;
  await new Promise((ok, fail) => process.send(
    { event, monotonic_ns: process.hrtime.bigint().toString(), ...data },
    error => error ? fail(error) : ok(),
  ));
}
const releaseHold = holdAfterVerify ? once(process, "SIGUSR2") : null;
const server = spawn(serverBinary, ["serve", configPath, "--diagnostics"], {
  stdio: ["ignore", "pipe", "pipe"],
});
let serverExited = false;
server.on("close", () => (serverExited = true));
async function capture() {
  await new Promise((ok, fail) => {
    let pending = "";
    const timer = setTimeout(() => finish(Error("Diagnostic deadline")), 5000);
    function finish(error) {
      clearTimeout(timer);
      server.stdout.off("data", receive);
      error ? fail(error) : ok();
    }
    function receive(bytes) {
      pending += bytes.toString();
      if (pending.length > 16 * 1024 * 1024)
        return finish(Error("Diagnostic output exceeds limit"));
      while (pending.includes("\n")) {
        const end = pending.indexOf("\n");
        const line = pending.slice(0, end);
        pending = pending.slice(end + 1);
        if (!line.startsWith("diagnostics ")) continue;
        try {
          const value = JSON.parse(line.slice(12));
          writeFileSync(join(out, "diagnostics.json"), JSON.stringify(value, null, 2));
          if (value.snapshot?.snapshot_complete !== true)
            throw Error("Incomplete server diagnostic snapshot");
          finish();
        } catch (error) { finish(error); }
        return;
      }
    }
    server.stdout.on("data", receive);
    server.kill("SIGUSR1");
  });
}
try {
  await new Promise((ok, fail) => {
    const timer = setTimeout(
      () => fail(Error("Server readiness deadline")),
      importConfig.deadline_ns / 1_000_000,
    );
    let tail = "";
    const receive = (b) => {
      writeSync(log, b);
      tail = (tail + b.toString()).slice(-8192);
      const m = tail.match(/ready node=\d+ native=127\.0\.0\.1:(\d+)/);
      if (m) {
        clearTimeout(timer);
        base.client.endpoint.port = Number(m[1]);
        readyMs ??= performance.now() - launchedAt;
        ok();
      }
    };
    server.stdout.on("data", receive);
    server.stderr.on("data", receive);
    server.once("error", fail);
    server.once("exit", (code) => {
      clearTimeout(timer);
      fail(Error("Server exited before ready: " + code));
    });
  });
  if (profileControl) {
    let command, disconnected;
    const gate = new Promise((ok, fail) => {
      command = value => value?.command === "start-import"
        ? ok() : fail(Error("Invalid profiler input gate"));
      disconnected = () => fail(Error("Profiler disconnected before input"));
      process.once("message", command);
      process.once("disconnect", disconnected);
    });
    try {
      await Promise.all([gate, profileEvent("wiki-server-ready", { pid: server.pid })]);
    } finally {
      process.off("message", command);
      process.off("disconnect", disconnected);
    }
    await capture();
  }
  writeFileSync(clientPath, JSON.stringify(importConfig, null, 2), {
    mode: 0o600,
  });
  chmodSync(clientPath, 0o600);
  // SDK awaitReady handles connection startup; process wrapper does not poll.
  const importerAt = performance.now();
  await profileEvent("wiki-import-start", { pid: server.pid });
  const child = spawn(
    resolve("zig-out/bin/burnish-wiki-import"),
    [clientPath, ...(stopArg ? [stopArg] : [])],
    { stdio: ["ignore", "pipe", "inherit"] },
  );
  const report = openSync(
    join(out, importConfig.verify_version !== null ? "recovery-result.json" : stopArg ? "stopped.json" : "result.json"),
    "w",
  );
  child.stdout.on("data", (b) => {
    process.stdout.write(b);
    writeSync(report, b);
  });
  const [code] = await once(child, "close");
  importerMs = performance.now() - importerAt;
  importerCode = code;
  closeSync(report);
  if (code !== 0) throw Error(`Importer exited ${code}`);
  verifiedMs = performance.now() - launchedAt;
  if (profileControl) await capture();
  await profileEvent("wiki-import-complete", { pid: server.pid, code, importer_ms: importerMs });
  if (releaseHold) {
    console.error(`${stopArg ? (importConfig.settle_prefix ? "Prefix searchable count verified" : "Durable prefix received") : "Verification complete"}; holding server for background diagnostics. Send SIGUSR2 to release.`);
    await releaseHold;
  }
} finally {
  if (!serverExited) {
    await capture().catch((error) => console.error(error.message));
    if (!serverExited) {
      const closed = once(server, "close");
      server.kill("SIGTERM");
      await closed;
    }
  }
  closeSync(log);
  writeFileSync(join(out, importConfig.verify_version !== null ? "recovery-execution.json" : "execution.json"), JSON.stringify({
    mode: importConfig.verify_version === null ? "ingest" : "recovery_search",
    server_ready_ms: readyMs, importer_ms: importerMs, importer_code: importerCode,
    verification_end_to_end_ms: verifiedMs,
    end_to_end_ms: performance.now() - launchedAt,
  }, null, 2));
}
