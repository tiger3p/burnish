// Configuration and resource preflight for one reproducible evaluation run.
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { tmpdir } from "node:os";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
const exec = promisify(execFile);
export async function plan(argv) {
  const options = Object.fromEntries(
    argv.map((x) => {
      const at = x.indexOf("=");
      if (!x.startsWith("--") || at < 0) throw Error("Use --key=value");
      return [x.slice(2, at), x.slice(at + 1)];
    }),
  );
  if (!options["host-limits"])
    throw Error(
      "Provide --host-limits=<JSON file> with memory_bytes, disk_bytes and outside_memory_bytes for this machine",
    );
  const hostLimits = JSON.parse(await readFile(options["host-limits"], "utf8"));
  const envelope = options["fixture-envelope"]
    ? JSON.parse(await readFile(options["fixture-envelope"], "utf8"))
    : null;
  if (
    envelope &&
    ![
      "data_heap_bytes",
      "control_heap_bytes",
      "native_heap_bytes",
    ].every((k) => Number.isSafeInteger(envelope[k]) && envelope[k] > 0)
  )
    throw Error("Invalid fixture resource envelope");
  const scenario = options.scenario
    ? JSON.parse(await readFile(resolve(options.scenario), "utf8"))
    : null;
  if (envelope?.input_bytes !== undefined && (!Number.isSafeInteger(envelope.input_bytes) || envelope.input_bytes <= 0))
    throw Error("Invalid fixture input byte ceiling");
  if (envelope?.wal_disk_bytes !== undefined && (!Number.isSafeInteger(envelope.wal_disk_bytes) || envelope.wal_disk_bytes <= 0))
    throw Error("Invalid fixture WAL byte ceiling");
  if (envelope?.wal_segment_bytes !== undefined && (!Number.isSafeInteger(envelope.wal_segment_bytes) || envelope.wal_segment_bytes <= 0))
    throw Error("Invalid fixture WAL segment byte ceiling");
  if (envelope?.checkpoint_wal_bytes !== undefined && (!Number.isSafeInteger(envelope.checkpoint_wal_bytes) || envelope.checkpoint_wal_bytes <= 0))
    throw Error("Invalid fixture checkpoint WAL byte ceiling");
  const profile = scenario ? "scenario" : (options.profile ?? "value");
  if (
    ![
      "scenario",
      "insert",
      "value",
      "relation",
      "read",
      "mixed",
      "fresh",
      "at_least",
    ].includes(profile)
  )
    throw Error("Unknown profile");
  const duration = Number(options.duration ?? 30),
    warmup = Number(options.warmup ?? 10),
    rate = Number(options.rate ?? 50);
  const seed = Number(options.seed ?? scenario?.seed_count ?? 128),
    inflight = Number(options.inflight ?? 32),
    shards = Number(options.shards ?? 8);
  const nodes = Number(options.nodes ?? 1);
  const consistency = options.consistency ?? "nrt";
  if (
    ![duration, warmup, rate, seed, inflight, shards].every(
      Number.isSafeInteger,
    ) ||
    duration < 1 ||
    warmup < 0 ||
    rate < 1 ||
    !Number.isSafeInteger(rate * (duration + warmup)) ||
    seed < 2 ||
    inflight < 1 ||
    shards < 1 ||
    ![1, 4].includes(nodes) ||
    !["nrt", "fresh", "at_least"].includes(consistency)
  )
    throw Error("Invalid bounded diagnostic fixture");
  if (options["instrument-node"] === "leader")
    throw Error("Multi-Raft has per-shard leaders; specify an explicit --instrument-node=<id> or --instrument-node=all");
  if (options["http-window"])
    throw Error("HTTP window does not apply to native SDK traffic");
  const watchdogSeconds = Number(options["watchdog-seconds"]);
  if (
    !Number.isSafeInteger(watchdogSeconds) ||
    watchdogSeconds < duration + warmup
  )
    throw Error("Provide --watchdog-seconds=<whole-run termination bound>");
  const instrument = options.instrument;
  if (
    instrument &&
    !["Time Profiler", "File Activity", "System Trace", "Allocations"].includes(instrument)
  )
    throw Error("Unknown instrument");
  const instrumentSeconds = options["instrument-seconds"]
    ? Number(options["instrument-seconds"])
    : null;
  if (
    instrument &&
    (!Number.isSafeInteger(instrumentSeconds) ||
      instrumentSeconds < 1 ||
      instrumentSeconds > watchdogSeconds)
  )
    throw Error("Invalid instrument capture duration");
  const sample = Number(options.sample ?? 0);
  if (!Number.isInteger(sample) || sample < 0 || sample > duration)
    throw Error("Invalid sample seconds");
  const output = resolve(
    options.out ?? `${tmpdir()}/burnish-performance/${Date.now()}-native-${profile}`,
  );
  const binary = resolve(options.bin ?? "zig-out/bin/burnish"),
    loader = resolve(options.loader ?? "zig-out/bin/burnish-load");
  const expectedOptimize = options.optimize ?? "ReleaseFast";
  const optimizeModes = { Debug: "debug", ReleaseSafe: "safe", ReleaseFast: "fast", ReleaseSmall: "small" };
  if (!Object.hasOwn(optimizeModes, expectedOptimize))
    throw Error("Invalid expected executable optimization mode");
  const binaryBuild = JSON.parse((await exec(binary, ["build-info"])).stdout);
  if (binaryBuild.optimize !== optimizeModes[expectedOptimize] || typeof binaryBuild.zig_version !== "string" || typeof binaryBuild.arch !== "string")
    throw Error(`Executable build mismatch: expected ${expectedOptimize}, got ${JSON.stringify(binaryBuild)}`);
  const driverBudget = {
    heap_bytes: 64 * 2 ** 20,
    stack_bytes: 48 * 2 ** 20,
    oracle_bytes: 64 * 2 ** 20,
  };
  let oracleEvery = Number(
    options["oracle-every"] ??
      Math.max(
        1,
        Math.ceil(
          (rate * (duration + warmup)) /
            (Math.floor(driverBudget.oracle_bytes / 65536) -
              Object.keys(scenario?.families ?? {}).length -
              2),
        ),
      ),
  );
  // Auto-selected oracle_every must be coprime to 2, 3, and 4 so per-family
  // sampling never aliases with q%2 (filtered vector/hybrid), q%3 (value/agg
  // variants), or q%4 (status) predicates.
  if (options["oracle-every"] === undefined && oracleEvery > 1) {
    while (oracleEvery % 2 === 0 || oracleEvery % 3 === 0) oracleEvery++;
  }
  const layout = JSON.parse((await exec(loader, ["--layout"])).stdout);
  const plannedRecords = seed + rate * (duration + warmup) + 2;
  const longestFamily = scenario
    ? Math.max(
        ...Object.keys(scenario.families).map((x) => Buffer.byteLength(x)),
      )
    : 0;
  const driverLedgerBytes =
    plannedRecords *
      (layout.sample_bytes + layout.capture_slot_bytes + longestFamily) +
    inflight * layout.work_bytes;
  if (
    driverLedgerBytes + driverBudget.heap_bytes + driverBudget.stack_bytes >
    2 ** 30
  )
    throw Error(
      "SDK driver ledger, heap and stacks exceed the 1GiB workload budget",
    );
  return {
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
  };
}
