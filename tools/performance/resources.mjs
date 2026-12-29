// OS lifetime peaks and simultaneous samples answer different questions.
// Counters are compared only within one process boot.
export function processSnapshots(logs) {
  const boots = new Map(),
    parseErrors = [];
  for (const [source, log] of Object.entries(logs)) {
    const lines = log.split("\n");
    if (lines.at(-1)?.startsWith("diagnostics "))
      parseErrors.push({ source, error: "IncompleteDiagnosticLine" });
    for (const line of lines.slice(0, -1)) {
      if (!line.startsWith("diagnostics ")) continue;
      try {
        const value = JSON.parse(line.slice(12)),
          os = value.process;
        if (!os?.available) continue;
        const nodeId = value.observation?.node ?? value.multi_raft?.node_id;
        const bootId = value.observation?.boot ?? os.pid;
        if (nodeId === undefined) throw TypeError("Missing node id in diagnostics");
        const key = JSON.stringify([nodeId, bootId, os.pid]);
        const list = boots.get(key) ?? [];
        list.push({ source, nodeId, bootId, value });
        boots.set(key, list);
      } catch (error) {
        parseErrors.push({ source, error: String(error) });
      }
    }
  }
  return { boots, parseErrors };
}
export function summarizeResources(logs, samples, driver, expectedPids = []) {
  const { boots, parseErrors } = processSnapshots(logs),
    processes = [];
  for (const captures of boots.values()) {
    const first = captures[0].value,
      last = captures.at(-1).value;
    processes.push({
      node: captures[0].nodeId,
      boot: captures[0].bootId,
      pid: first.process.pid,
      captures: captures.length,
      max_rss_bytes: Math.max(
        ...captures.map((x) => x.value.process.max_rss_bytes),
      ),
      cpu_user_us: last.process.user_cpu_us - first.process.user_cpu_us,
      cpu_system_us: last.process.system_cpu_us - first.process.system_cpu_us,
      capture_scope:
        "first diagnostics through final diagnostics; includes setup input and drain",
      physical_counters: { before: first.process, after: last.process },
    });
  }
  let simultaneous = 0;
  const pids = new Set(processes.map((p) => p.pid));
  for (const sample of samples) {
    let sum = 0,
      seen = 0;
    for (const line of (sample.ps ?? "").trim().split("\n")) {
      const cols = line.trim().split(/\s+/);
      if (pids.has(Number(cols[0]))) {
        sum += Number(cols[1]) * 1024;
        seen++;
      }
    }
    if (seen === pids.size && pids.size > 0)
      simultaneous = Math.max(simultaneous, sum);
  }
  return {
    schema: 1,
    processes,
    missing_process_counters:
      processes.length === 0 ||
      expectedPids.some(
        (pid) => !processes.some((p) => p.pid === pid && p.captures >= 2),
      ),
    expected_pids: expectedPids,
    parse_errors: parseErrors,
    db_peak_rss_upper_bound_bytes: processes.length
      ? processes.reduce((n, p) => n + p.max_rss_bytes, 0)
      : null,
    db_simultaneous_sample_peak_bytes: simultaneous || null,
    driver_process: driver?.process ?? null,
    interpretation:
      "sum of lifetime per-process peaks is a conservative bound; ps values are sampled simultaneous RSS, not the exact peak",
  };
}
