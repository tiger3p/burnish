import test from "node:test";
import assert from "node:assert/strict";
import { summarizeResources } from "./resources.mjs";
test("boot identity separates restart counters and peaks do not become simultaneous peaks", () => {
  const row = (node, pid, boot, peak, cpu) =>
    "diagnostics " +
    JSON.stringify({
      observation: { node, boot },
      process: {
        available: true,
        pid,
        max_rss_bytes: peak,
        user_cpu_us: cpu,
        system_cpu_us: 0,
      },
    }) +
    "\n";
  const value = summarizeResources(
    {
      a: row(1, 10, 1, 2048, 3) + row(1, 10, 1, 4096, 7),
      b: row(2, 20, 1, 8192, 9) + row(2, 21, 2, 2048, 1),
    },
    [{ ps: "10 1 0 0:00\n20 2 0 0:00\n" }],
    null,
  );
  assert.equal(value.processes.length, 3);
  assert.equal(value.processes[0].cpu_user_us, 4);
  assert.equal(value.db_peak_rss_upper_bound_bytes, 14336);
  assert.equal(value.db_simultaneous_sample_peak_bytes, null);
});
