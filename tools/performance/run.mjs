#!/usr/bin/env node
// Orchestration only: all workload traffic uses the public native Zig SDK.
import { spawn, execFile } from "node:child_process";
import { mkdir, writeFile, readFile, statfs, copyFile, cp } from "node:fs/promises";
import { randomBytes } from "node:crypto";
import { resolve, dirname } from "node:path";
import { promisify } from "node:util";
import { localFixture } from "./fixture.mjs";
import { clusterFixture } from "./peers.mjs";
import { prepareHost, captureHost } from "./host-resources.mjs";
import { summarize } from "./outcomes.mjs";
import { summarizeResources } from "./resources.mjs";
import { verify, rows, parseOracleJson, stringifyOracleJson } from "./oracle.mjs";
import { plan } from "./plan.mjs";
import { summarizeProfile } from "./profile.mjs";
import { inventory } from "./artifacts.mjs";
import { mapClocks } from "./clock-map.mjs";
const exec = promisify(execFile);
const {
  options,
  hostLimits,
  envelope,
  scenario,
  profile,
  duration,
  warmup,
  rate,
  seed,
  inflight,
  shards,
  nodes,
  consistency,
  watchdogSeconds,
  instrument,
  instrumentSeconds,
  sample,
  output,
  binary,
  binaryBuild,
  loader,
  driverBudget,
  oracleEvery,
  layout,
  plannedRecords,
  driverLedgerBytes,
} = await plan(process.argv.slice(2));
await mkdir(dirname(output), { recursive: true });
await mkdir(output);
if (scenario) {
  scenario.page_probe_enabled = options["page-probe"] === "true";
  scenario.seed_mode = options["seed-mode"] ?? "single";
  scenario.original_inputs = {
    seed: scenario.seed_input,
    load: scenario.load_input,
  };
  await copyFile(scenario.seed_input, output + "/seed-input.jsonl");
  await copyFile(scenario.load_input, output + "/load-input.jsonl");
  scenario.seed_input = output + "/seed-input.jsonl";
  scenario.load_input = output + "/load-input.jsonl";
}
const disk = await statfs(output);
if (disk.bavail * disk.bsize < 30 * 2 ** 30)
  throw Error("Less than 30GiB free");
const secret = randomBytes(24).toString("hex");
const processEnvironment = Object.fromEntries(
  ["PATH", "HOME", "TMPDIR", "LANG", "BURNISH_ENCRYPTION_KEY"]
    .filter((k) => process.env[k])
    .map((k) => [k, process.env[k]]),
);
function start(path, args, environment = processEnvironment, stdin = "ignore") {
  const child = spawn(path, args, {
    env: environment,
    stdio: [stdin, "pipe", "pipe"],
  });
  const process = { child, stdout: "", stderr: "", exit: null };
  child.stdout.on("data", (x) => (process.stdout += x));
  child.stderr.on("data", (x) => (process.stderr += x));
  process.exited = new Promise((resolve) => {
    child.once("error", (error) => {
      process.exit = { error: String(error) };
      resolve(process.exit);
    });
    child.once("close", (code, signal) => {
      process.exit = { code, signal };
      resolve(process.exit);
    });
  });
  return process;
}
async function stop(process, signal = "SIGTERM", graceMs = 10000) {
  if (!process || process.exit) return;
  process.child.kill(signal);
  const timer = setTimeout(() => process.child.kill("SIGKILL"), graceMs);
  await process.exited;
  clearTimeout(timer);
}
async function ready(process) {
  return await new Promise((resolve, reject) => {
    const timer = setTimeout(
      () => finish(Error(`Startup timeout: ${process.stderr}`)),
      10000,
    );
    const listen = () => {
      const match = process.stdout.match(
        /ready node=\d+ native=127\.0\.0\.1:(\d+)/,
      );
      if (match) finish(null, Number(match[1]));
    };
    function finish(error, port) {
      clearTimeout(timer);
      process.child.stdout.off("data", listen);
      error ? reject(error) : resolve(port);
    }
    process.child.stdout.on("data", listen);
    process.exited.then(() =>
      finish(Error(`Server exited: ${process.stderr}`)),
    );
    listen();
  });
}
async function tracingStarted(process) {
  await new Promise((resolve, reject) => {
    const timer = setTimeout(
      () => finish(Error("Profiler startup deadline")),
      30000,
    );
    function finish(error) {
      clearTimeout(timer);
      process.child.stdout.off("data", listen);
      process.child.stderr.off("data", listen);
      error ? reject(error) : resolve();
    }
    function listen() {
      if (
        /Recording started|Ctrl-C to stop the recording/i.test(
          process.stdout + process.stderr,
        )
      )
        finish();
    }
    process.child.stdout.on("data", listen);
    process.child.stderr.on("data", listen);
    process.exited.then(() =>
      finish(
        Error(
          `Profiler exited before workload: ${process.stdout} ${process.stderr}`,
        ),
      ),
    );
    listen();
  });
}
if (scenario) {
  scenario.measured_families = {};
  let ordinal = 0;
  for await (const row of rows(scenario.load_input)) {
    if (ordinal++ >= warmup * rate)
      scenario.measured_families[row.family] =
        (scenario.measured_families[row.family] ?? 0) + 1;
  }
  if (ordinal !== rate * (duration + warmup))
    throw Error("Workload input count differs from scheduled requests");
}
let peers, server, load, profiler, sampler, rssTimer;
let profileTimer, profileStart, profileEnd, profileAnchorTimer, profileAnchor, gateRelease;
let gateAborted = false;
const profileDelay = Number(options["instrument-delay-seconds"] ?? 0);
if (!Number.isSafeInteger(profileDelay) || profileDelay < 0 || profileDelay >= watchdogSeconds)
  throw Error("Invalid instrument delay");
const profilePhase = options["instrument-phase"] ?? "seed";
const captureInitial = options["capture-initial-view"] === "true";
if (options["capture-initial-view"] !== undefined && !["true", "false"].includes(options["capture-initial-view"])) throw Error("Invalid initial view capture switch");
const initialGate = captureInitial || profilePhase === "online";
const overlapRate = Number(options["overlap-search-rate"] ?? 0);
const overlapActive = Number(options["overlap-search-active"] ?? 16);
if (!Number.isSafeInteger(overlapRate) || overlapRate < 0 || !Number.isSafeInteger(overlapActive) || overlapActive <= 0 || (overlapRate && (nodes !== 1 || options["seed-mode"] !== "set" || overlapActive >= inflight))) throw Error("Invalid overlap search configuration");
const profileWindow = Number(options["instrument-window-seconds"] ?? 0);
if (!Number.isSafeInteger(profileWindow) || profileWindow < 0 || (profileWindow !== 0 && (!instrument || profileWindow > instrumentSeconds))) throw Error("Invalid instrument window");
if (!["seed", "online"].includes(profilePhase) || (profilePhase === "online" && (!instrument || profileDelay !== 0))) throw Error("Invalid instrument phase");
const rss = [],
  snapshots = [];
let failure;
let failureCapture = null;
const hostVm = [];
let snapshotChain = Promise.resolve();
function snapshot(label) {
  const next = snapshotChain.then(() => snapshotNow(label));
  snapshotChain = next.catch(() => {});
  return next;
}
async function snapshotNow(label) {
  if (!server || server.exit) return;
  await new Promise((resolve, reject) => {
    const before = server.stdout
      .split("\n")
      .slice(0, -1)
      .filter((x) => x.startsWith("diagnostics ")).length;
    const timer = setTimeout(
      () => finish(Error("Diagnostic snapshot deadline")),
      5000,
    );
    function finish(error) {
      clearTimeout(timer);
      server.child.stdout.off("data", listen);
      error ? reject(error) : resolve();
    }
    function listen() {
      const lines = server.stdout
        .split("\n")
        .slice(0, -1)
        .filter((x) => x.startsWith("diagnostics "));
      if (lines.length > before) {
        try {
          const value = JSON.parse(lines[before].slice(12));
          snapshots.push({ label, observed_at_ms: Date.now(), value });
          if (value.snapshot?.snapshot_complete !== true)
            throw Error(`Incomplete primary snapshot: ${value.error ?? "missing completion"}`);
          finish();
        } catch (error) {
          finish(error);
        }
      }
    }
    server.child.stdout.on("data", listen);
    server.child.kill("SIGUSR1");
  });
  if (peers) await peers.snapshot(label);
  const current = [snapshots.at(-1).value];
  for (const log of Object.values(peers?.logs() ?? {})) {
    const line = log.split("\n").filter((x) => x.startsWith("diagnostics ")).at(-1);
    if (line) current.push(JSON.parse(line.slice(12)));
  }
  await writeFile(output + "/latest-status.json", JSON.stringify({label, nodes: current.map((v) => ({
    node_id: v.multi_raft?.node_id ?? null,
    mounted_shards: v.multi_raft?.mounted_shard_groups ?? null,
    total_shards: v.multi_raft?.total_cluster_shards ?? null,
    shard_proposals: v.multi_raft?.shard_proposals ?? null,
    group_commits: v.multi_raft?.group_commits ?? null,
    shared_wal_bytes: v.multi_raft?.shared_wal_bytes ?? null,
    shared_wal_fsyncs: v.multi_raft?.shared_wal_fsyncs ?? null,
    checkpoints_written: v.multi_raft?.checkpoints_written ?? null,
    total_live_docs: v.multi_raft?.total_live_docs ?? null,
    snapshot_complete: v.snapshot?.snapshot_complete ?? null,
    heap_charges: v.heap_charges ?? null,
  }))}, null, 2));
  // Explicit boundaries survive short runs with fewer than two periodic
  // samples. ps time is cumulative process CPU (centisecond resolution).
  const pids = [server.child.pid, ...(peers?.pids() ?? [])];
  rss.push({
    label,
    at: Date.now(),
    ps: (
      await exec("ps", ["-o", "pid=,rss=,%cpu=,time=", "-p", pids.join(",")])
    ).stdout,
  });
}
try {
  hostVm.push({ label: "before-deployment", value: await captureHost() });
  peers =
    nodes === 4
      ? await clusterFixture({
          output,
          shards,
          secret,
          binary,
          hostLimits,
          definitions: scenario?.definitions,
          envelope,
        })
      : null;
  const config =
    peers?.config ??
    localFixture({
      output,
      shards,
      secret,
      definitions: scenario?.definitions,
      envelope,
    });
  if (overlapRate) config.ingress.call_budget = inflight;
  await writeFile(`${output}/config.json`, JSON.stringify(config, null, 2));
  if (!peers)
    await prepareHost({
      configs: [config],
      paths: [`${output}/config.json`],
      binary,
      limits: hostLimits,
    });
  await writeFile(
    `${output}/source.patch`,
    (await exec("git", ["diff", "--", "src", "tools/performance", "build.zig"]))
      .stdout,
  );
  if (scenario) scenario.input_line_bytes = config.ingress.input_bytes;
  await writeFile(
    `${output}/manifest.json`,
    JSON.stringify(
      {
        revision: (await exec("git", ["rev-parse", "HEAD"])).stdout.trim(),
        dirty: (await exec("git", ["status", "--short"])).stdout,
        binary,
        binary_build: binaryBuild,
        binarySha256: (
          await exec("shasum", ["-a", "256", binary])
        ).stdout.split(/\s+/)[0],
        loader,
        loaderSha256: (
          await exec("shasum", ["-a", "256", loader])
        ).stdout.split(/\s+/)[0],
        profile,
        duration,
        warmup,
        rate,
        seed,
        inflight,
        shards,
        nodes,
        consistency,
        instrument,
        instrumentSeconds,
        watchdogSeconds,
        sample,
        hardware: (
          await exec("sysctl", ["-n", "hw.model", "hw.memsize", "hw.ncpu"])
        ).stdout,
        environment: (await exec("sw_vers", [])).stdout,
        placement:
          nodes === 1
            ? "one voter and local read partitions"
            : "four voters; three read replicas per partition; no full-placement intersection; one source owner; all on one machine",
        traffic:
          overlapRate
            ? "typed SDK ingest with independent open-loop text search until initial fresh"
            : options["seed-mode"] === "set"
            ? "typed SDK ingest pages then concurrent single-item API calls"
            : "concurrent single-item Zig SDK calls over persistent verified TLS",
        scenario,
        overlap_search: overlapRate ? { rate: overlapRate, active: overlapActive, ingest_window: inflight - overlapActive, fixture: "fields-only-100k/body-w0000042" } : null,
        fixture_envelope: envelope,
        input_hashes: scenario
          ? {
              seed: (
                await exec("shasum", ["-a", "256", scenario.seed_input])
              ).stdout.split(/\s+/)[0],
              load: (
                await exec("shasum", ["-a", "256", scenario.load_input])
              ).stdout.split(/\s+/)[0],
            }
          : null,
        driver: {
          layout,
          ledger_bytes: driverLedgerBytes,
          ...driverBudget,
          oracle_every: oracleEvery,
        },
        fixture: scenario
          ? scenario.profile
          : "cyclic keys with ring references",
        admission: {
          physicalConnections: config.ingress.connections,
          callBudget: config.ingress.call_budget,
        },
        clock: "SDK load: std.Io.Clock.awake; monotonic nanoseconds",
        planned: rate * duration,
      },
      null,
      2,
    ),
  );
  server = start(binary, ["serve", `${output}/config.json`, "--diagnostics"]);
  const [port] = await Promise.all([ready(server), ...(peers ? [peers.ready()] : [])]);
  await writeFile(
    `${output}/client.json`,
    JSON.stringify(
      {
        client: {
          endpoint: { host: "127.0.0.1", port, server_name: "localhost" },
          trust: { file: resolve("testdata/client-tls/localhost.pem") },
          credential: secret,
          expected_domain: Array(16).fill(3),
          expected_client: "diagnostic",
          heap_bytes: driverBudget.heap_bytes,
          active_calls: inflight,
          frame_bytes: 16384,
          worker_count: 1,
          stack_bytes: driverBudget.stack_bytes,
          handshake_ns: 5000000000,
          drain_ns: 5000000000,
          certificate_bytes: 65536,
        },
        profile_online_gate: initialGate,
        overlap: overlapRate ? { rate: overlapRate, active: overlapActive } : null,
        input_bytes: config.ingress.input_bytes,
        response_bytes: config.ingress.response_bytes,
        deadline_ns: 5000000000,
        run_deadline_ns: JSON.rawJSON(
          String(BigInt(watchdogSeconds) * 1000000000n),
        ),
        consistency,
        ...(scenario
          ? {
              seed_mode: options["seed-mode"] ?? "single",
              page_cases:
                options["page-probe"] === "true" ? scenario.page_cases : [],
              ingest_kinds: scenario.definitions.map((d) => d.kind),
              families: Object.keys(scenario.families),
              seed_input: resolve(scenario.seed_input),
              load_input: resolve(scenario.load_input),
              oracle_every: oracleEvery,
              oracle_bytes: driverBudget.oracle_bytes,
            }
          : {}),
      },
      null,
      2,
    ),
  );
  await snapshot("before");
  const pids = [server.child.pid, ...(peers?.pids() ?? [])];
  let sampling = false;
  rssTimer = setInterval(async () => {
    if (sampling) return;
    sampling = true;
    try {
      rss.push({
        at: Date.now(),
        ps: (
          await exec("ps", [
            "-o",
            "pid=,rss=,%cpu=,time=",
            "-p",
            [
              ...pids,
              ...(load?.child.pid && !load.exit ? [load.child.pid] : []),
            ].join(","),
          ])
        ).stdout,
      });
    } catch (error) {
      rss.push({ at: Date.now(), error: String(error) });
    } finally {
      sampling = false;
    }
  }, 1000);
  async function startProfiler() {
    await snapshot("profile-target");
    const targets = [
      { node: config.journal.identity.node, pid: server.child.pid },
      ...(peers?.processes() ?? []),
    ];
    const profileDeployment = options["instrument-node"] === "all";
    if (options["instrument-node"] === "leader")
      throw Error("Multi-Raft has per-shard leaders; specify an explicit --instrument-node=<id> or --instrument-node=all");
    const target = targets.find(
      (p) =>
        p.node ===
        Number(profileDeployment ? config.journal.identity.node : (options["instrument-node"] ?? config.journal.identity.node)),
    );
    if (!target) throw Error("Profiler node is not in this deployment");
    const xcodeEnvironment = {
      ...processEnvironment,
      DEVELOPER_DIR:
        process.env.DEVELOPER_DIR ??
        "/Applications/Xcode.app/Contents/Developer",
    };
    const xcode = {
      target,
      targets: profileDeployment ? targets : undefined,
      delay_seconds: profileDelay,
      phase: profilePhase,
      window_seconds: profileWindow,
      template: instrument,
      marker_instrument: "Points of Interest",
      version: (
        await exec("/usr/bin/xcrun", ["xcodebuild", "-version"], {
          env: xcodeEnvironment,
        })
      ).stdout,
      binary_uuid: (
        await exec("/usr/bin/xcrun", ["dwarfdump", "--uuid", binary], {
          env: xcodeEnvironment,
        })
      ).stdout,
    };
    if (options.dsym) {
      // A retained dSYM survives build-cache cleanup; UUID validation below
      // binds it to this exact executable, never to a similar source revision.
      await cp(resolve(options.dsym), output + "/server.dSYM", { recursive: true, errorOnExist: true, force: false });
    } else {
      const symbols = await exec("/usr/bin/xcrun", ["dsymutil", binary, "-o", output + "/server.dSYM"], { env: xcodeEnvironment });
      await writeFile(output + "/symbols.stderr.log", symbols.stderr);
      if (symbols.stderr.includes("unable to open object file"))
        throw Error("ProfilerDebugObjectMissing: retain the binary's build cache or pass its matching --dsym");
    }
    xcode.dsym_uuid = (
      await exec(
        "/usr/bin/xcrun",
        ["dwarfdump", "--uuid", output + "/server.dSYM"],
        { env: xcodeEnvironment },
      )
    ).stdout;
    const binaryUuid = xcode.binary_uuid.match(/UUID: ([\w-]+)/)?.[1];
    if (!binaryUuid || !xcode.dsym_uuid.includes(binaryUuid)) throw Error("ProfilerSymbolUUIDMismatch");
    await writeFile(output + "/profiler.json", JSON.stringify(xcode, null, 2));
    profiler = start(
      "/usr/bin/xcrun",
      [
        "xctrace",
        "record",
        "--template",
        instrument,
        "--instrument",
        "Points of Interest",
        ...(profileDeployment ? ["--all-processes"] : ["--attach", String(target.pid)]),
        "--time-limit",
        `${instrumentSeconds}s`,
        ...(profileWindow ? ["--window", `${profileWindow}s`] : []),
        "--output",
        `${output}/profile.trace`,
      ],
      {
        ...processEnvironment,
        DEVELOPER_DIR: xcodeEnvironment.DEVELOPER_DIR,
      },
    );
    try {
      await tracingStarted(profiler);
    } catch (error) {
      await stop(profiler);
      throw error;
    }
    await snapshot("profile-start");
    // Both anchors must occur inside the actual trace. The process-exit
    // snapshot is too late to guarantee a second recorded signpost.
    if (!profileWindow) profileAnchorTimer = setTimeout(() => {
      if (profiler.exit) return;
      profileAnchor = snapshot("profile-anchor");
      profileAnchor.catch((error) => { failure ??= error; });
    }, instrumentSeconds * 500);
    profileEnd = profiler.exited.then(() => snapshot("profile-end"));
    profileEnd.catch((error) => { failure ??= error; });
  }
  if (instrument && profilePhase === "seed" && profileDelay === 0) {
    profileStart = startProfiler();
    await profileStart;
  }
  if (sample)
    sampler = start("/usr/bin/sample", [
      String(server.child.pid),
      String(sample),
      "-file",
      `${output}/sample.txt`,
    ]);
  if (captureInitial) await snapshot("before-ingest");
  load = start(loader, [
    `${output}/client.json`,
    profile,
    String(rate),
    String(warmup),
    String(duration),
    String(seed),
    String(inflight),
    `${output}/samples.jsonl`,
  ], processEnvironment, initialGate ? "pipe" : "ignore");
  if (initialGate) {
    load.child.stdin.on("error", () => {});
    let opened = false;
    const listen = () => {
      if (opened || gateAborted || !load.stderr.includes("profile-online-ready\n")) return;
      opened = true;
      load.child.stderr.off("data", listen);
      const ready = captureInitial ? snapshot("initial-visible") : Promise.resolve();
      gateRelease = ready.then(() => {
        if (gateAborted || failure || load.exit || server.exit) return;
        if (profilePhase === "online") {
          profileStart = startProfiler();
          return profileStart;
        }
      }).then(() => {
        if (!gateAborted && !failure && !load.exit && !server.exit && !load.child.stdin.destroyed) {
          load.child.stdin.end(Buffer.from([1]));
        } else if (!load.exit) {
          load.child.kill("SIGTERM");
        }
      }).catch((error) => {
        failure ??= error;
        if (!load.exit) load.child.kill("SIGTERM");
      });
    };
    load.child.stderr.on("data", listen);
    listen();
  }
  if (instrument && profileDelay > 0) {
    profileTimer = setTimeout(() => {
      profileStart = startProfiler();
      profileStart.catch((error) => { failure ??= error; });
    }, profileDelay * 1000);
  }
  const timeout = setTimeout(() => {
    failure ??= Error("Load watchdog; inspect server and loader logs");
    load.child.kill("SIGTERM");
  }, watchdogSeconds * 1000);
  const ended = await Promise.race([
    load.exited.then(() => null),
    server.exited.then((exit) => ({ node: config.journal.identity.node, exit })),
    ...(peers ? [peers.ended] : []),
  ]);
  if (ended) {
    failure ??= Error(`Node exited during workload: ${JSON.stringify(ended)}`);
    await stop(load);
  }
  clearTimeout(timeout);
  if (load.exit.code !== 0)
    failure ??= Error(`Loader failed: ${JSON.stringify(load.exit)} ${load.stderr}`);
  await snapshot("after");
  // Rolling capture drops startup anchors. Both retained clock markers are
  // collected after workload completion, avoiding a mid-load full snapshot.
  if (profileWindow && profiler && !profiler.exit) await snapshot("profile-tail-anchor");
} catch (error) {
  failure ??= error;
} finally {
  gateAborted = true;
  clearTimeout(profileTimer);
  if (gateRelease) await gateRelease;
  if (profileStart) await profileStart.catch((error) => { failure ??= error; });
  clearTimeout(profileAnchorTimer);
  if (profileAnchor) await profileAnchor.catch((error) => { failure ??= error; });
  clearInterval(rssTimer);
  if (load && !load.exit) await stop(load);
  if (failure && server && !server.exit) {
    // Capture owners before shutdown changes their phases. This uses the same
    // bounded event-driven snapshot as normal boundaries, once per failed run.
    const startedAt = Date.now();
    try {
      await snapshot("failure-before-stop");
      failureCapture = { complete: true, started_at_ms: startedAt, finished_at_ms: Date.now() };
    } catch (error) {
      failureCapture = { complete: false, started_at_ms: startedAt, finished_at_ms: Date.now(), error: String(error) };
    }
  }
  if (profiler && !profiler.exit) {
    // Recorder finalization writes a trace archive, unlike a server stop.
    // Let it drain within the configured experiment watchdog budget.
    await stop(profiler, "SIGINT", watchdogSeconds * 1000);
  }
  if (profiler && profiler.exit?.code !== 0)
    failure ??= Error(`Profiler failed: ${JSON.stringify(profiler.exit)}`);
  if (profileEnd) await profileEnd.catch((error) => { failure ??= error; });
  if (sampler) await sampler.exited;
  await stop(server); // fence source while journal quorum is still alive
  if (peers) await peers.close();
  if (server?.exit?.code !== 0)
    failure ??= Error(
      "Server did not close cleanly: " + JSON.stringify(server?.exit),
    );
  if (peers?.exits().some((p) => p.exit?.code !== 0))
    failure ??= Error(
      "Peer did not close cleanly: " + JSON.stringify(peers.exits()),
    );
  try {
    hostVm.push({ label: "after-deployment", value: await captureHost() });
  } catch (error) {
    failure ??= error;
  }
  await writeFile(
    output + "/host-resources.json",
    JSON.stringify(hostVm, null, 2),
  );
  for (const [name, p] of [
    ["server", server],
    ["loader", load],
    ["profiler", profiler],
    ["sampler", sampler],
  ])
    if (p) {
      await writeFile(`${output}/${name}.stdout.log`, p.stdout);
      await writeFile(`${output}/${name}.stderr.log`, p.stderr);
    }
  await writeFile(
    `${output}/diagnostics.json`,
    JSON.stringify(snapshots, null, 2),
  );
  await writeFile(`${output}/resources.json`, JSON.stringify(rss, null, 2));
}
let profileReport = null;
if (profiler && profiler.exit?.code === 0) {
  try {
    const env = {
      ...processEnvironment,
      DEVELOPER_DIR:
        process.env.DEVELOPER_DIR ??
        "/Applications/Xcode.app/Contents/Developer",
    };
    await exec(
      "/usr/bin/xcrun",
      [
        "xctrace",
        "export",
        "--input",
        output + "/profile.trace",
        "--toc",
        "--output",
        output + "/profile-toc.xml",
      ],
      { env },
    );
    await exec(
      "/usr/bin/xcrun",
      [
        "xctrace",
        "export",
        "--input",
        output + "/profile.trace",
        "--xpath",
        '/trace-toc/run[@number="1"]/data/table[@schema="os-signpost"]',
        "--output",
        output + "/signposts.xml",
      ],
      { env },
    );
    const clockMap = await mapClocks(
      output,
      { primary: server?.stdout ?? "", ...(peers?.logs() ?? {}) },
      JSON.parse(await readFile(output + "/profiler.json", "utf8")).target,
    );
    if (instrument === "File Activity") {
      await exec(
        "/usr/bin/xcrun",
        [
          "xctrace",
          "export",
          "--input",
          output + "/profile.trace",
          "--xpath",
          '/trace-toc/run/data/table[@schema="RawVirtualfilesystemCalls"]',
          "--output",
          output + "/filesystem.xml",
        ],
        { env },
      );
      await exec(process.execPath, [
        "tools/performance/trace_summary.mjs",
        output + "/filesystem.xml",
        output + "/filesystem-summary.json",
      ]);
    }
    if (instrument === "Time Profiler") {
      await exec(
        "/usr/bin/xcrun",
        [
          "xctrace",
          "export",
          "--input",
          output + "/profile.trace",
          "--xpath",
          '/trace-toc/run[@number="1"]/data/table[@schema="time-profile"]',
          "--output",
          output + "/time-profile.xml",
        ],
        { env },
      );
      profileReport = await summarizeProfile(
        output + "/time-profile.xml",
        JSON.parse(await readFile(output + "/profiler.json", "utf8")),
      );
      profileReport.clock_correspondence = clockMap.status;
      await writeFile(
        output + "/profile-summary.json",
        JSON.stringify(profileReport, null, 2),
      );
      if (profileReport.samples === 0 || profileReport.product_frames === 0)
        throw Error("Profiler captured no product CPU stacks");
    }
    if (clockMap.status !== "mapped")
      throw Error("Profiler clock correspondence " + clockMap.status);
  } catch (error) {
    failure ??= error;
  }
}
let samples = [],
  samplesAvailable = false;
try {
  samples = (await readFile(`${output}/samples.jsonl`, "utf8"))
    .trim()
    .split("\n")
    .filter(Boolean)
    .map((x) => parseOracleJson(x));
  samplesAvailable = true;
} catch (error) {
  failure ??= error;
}
const outcomeReport = samplesAvailable
  ? summarize(samples, rate * duration, scenario?.measured_families)
  : { planned: rate * duration, submitted: null, omitted: null, groups: {} };
samples = [];
let correctness = null;
if (scenario && samplesAvailable) {
  try {
    correctness = await verify(output, scenario);
    if (correctness.status !== "pass")
      failure ??= Error("Independent oracle " + correctness.status);
  } catch (error) {
    correctness = { status: "incomplete", error: String(error) };
    await writeFile(
      output + "/correctness.json",
      stringifyOracleJson(correctness, 2),
    );
    failure ??= error;
  }
}
const logs = { primary: server?.stdout ?? "", ...(peers?.logs() ?? {}) };
let driverReport = null;
try {
  driverReport = JSON.parse(load?.stdout.trim() ?? "");
} catch {}
const resources = summarizeResources(logs, rss, driverReport, [
  ...(server ? [server.child.pid] : []),
  ...(peers?.pids() ?? []),
]);
const own = process.resourceUsage();
const ownPeak = own.maxRSS * 1024;
const driverPeak = driverReport?.process?.max_rss_bytes ?? null;
const toolBudget = 2 ** 30;
resources.tooling = {
  budget_bytes: toolBudget,
  orchestrator: {
    cpu_user_us: own.userCPUTime,
    cpu_system_us: own.systemCPUTime,
    lifetime_max_rss_bytes: ownPeak,
  },
  sdk_driver: driverReport?.process ?? null,
  peak_rss_upper_bound_bytes: driverPeak === null ? null : ownPeak + driverPeak,
  within_rss_budget:
    driverPeak === null
      ? null
      : ownPeak > toolBudget || driverPeak > toolBudget
        ? false
        : ownPeak + driverPeak <= toolBudget
          ? true
          : null,
  scope:
    "orchestrator includes post-run oracle; sum of lifetime process peaks is a conservative bound, not simultaneous RSS; Xcode helper memory is separate",
};
const beforeVm = hostVm.find((x) => x.label === "before-deployment")?.value,
  afterVm = hostVm.find((x) => x.label === "after-deployment")?.value;
resources.host_vm = {
  captures: hostVm,
  swap_increase:
    beforeVm && afterVm
      ? {
          in_pages: afterVm.swap_in_pages - beforeVm.swap_in_pages,
          out_pages: afterVm.swap_out_pages - beforeVm.swap_out_pages,
        }
      : null,
  scope:
    "whole host during deployment; includes other applications, not attributed to the DB",
};
if (resources.tooling.within_rss_budget === false)
  failure ??= Error("Driver/oracle exceeded 1GiB RSS budget");
if (resources.missing_process_counters || resources.parse_errors.length)
  failure ??= Error("Incomplete process resource evidence");
await writeFile(
  output + "/resource-summary.json",
  JSON.stringify(resources, null, 2),
);
const report = {
  output,
  failure: failure ? String(failure) : null,
  failure_capture: failureCapture,
  serverExit: server?.exit,
  loaderExit: load?.exit,
  profilerExit: profiler?.exit,
  samplerExit: sampler?.exit,
  measurement_available: samplesAvailable,
  correctness,
  profile: profileReport
    ? {
        samples: profileReport.samples,
        missing_stacks: profileReport.missing_stacks,
        unresolved_product_frames: profileReport.unresolved_product_frames,
      }
    : null,
  resources,
  ...outcomeReport,
};
await writeFile(`${output}/summary.json`, stringifyOracleJson(report, 2));
const artifacts = await inventory(output, {
  failure,
  scenario,
  instrument,
  nodes,
});
if (artifacts.status !== "complete") process.exitCode = 1;
console.log(stringifyOracleJson(report, 2));
if (failure) process.exitCode = 1;
