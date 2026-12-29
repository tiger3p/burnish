// Match emitted signposts to bracketed awake-clock observations. Nanoseconds
// remain decimal integers; enabling OS logging alone is no capture proof.
import { readFile, writeFile } from "node:fs/promises";
const attr = (s, k) => s.match(new RegExp("\\b" + k + '="([^"]*)"'))?.[1];
export async function mapClocks(directory, logs, target) {
  const pairs = new Map();
  for (const log of Object.values(logs))
    for (const line of log.split("\n")) {
      if (!line.startsWith("diagnostics ")) continue;
      let value;
      try {
        value = JSON.parse(line.slice(12));
      } catch {
        continue;
      }
      const raw = line.match(/"clock_pair":(\{[^}]+\})/)?.[1];
      if (
        !raw ||
        value.process?.pid !== target.pid ||
        !value.clock_pair.emitted
      )
        continue;
      const pair = value.clock_pair;
      pairs.set(String(pair.ordinal), {
        ordinal: pair.ordinal,
        thread: String(pair.thread),
        before_ns: raw.match(/"before_ns":(-?\d+)/)[1],
        after_ns: raw.match(/"after_ns":(-?\d+)/)[1],
      });
    }
  const xml = await readFile(directory + "/signposts.xml", "utf8"),
    defs = new Map(),
    markers = [];
  const seen = new Map();
  for (const m of xml.matchAll(/<([\w-]+)\b([^>]*?\bid="(\d+)"[^>]*)>/g))
    defs.set(m[3], { fmt: attr(m[2], "fmt") });
  for (const m of xml.matchAll(
    /<([\w-]+)\b([^>]*?\bid="(\d+)"[^>]*)>([^<]*)<\/\1>/g,
  ))
    if (defs.has(m[3])) defs.get(m[3]).value = m[4];
  function cell(row, tag) {
    const a = row.match(new RegExp("<" + tag + "\\b([^>]*)>"))?.[1] ?? "";
    return defs.get(attr(a, "id") ?? attr(a, "ref"));
  }
  for (const m of xml.matchAll(/<row>([\s\S]*?)<\/row>/g)) {
    const row = m[1];
    if (
      cell(row, "signpost-name")?.fmt !== "diagnostic-clock" ||
      cell(row, "subsystem")?.fmt !== "burnish.observation"
    )
      continue;
    const ordinal = cell(row, "os-log-metadata")?.fmt?.match(
        /marker=(\d+)/,
      )?.[1],
      pid = Number(cell(row, "process")?.fmt?.match(/\((\d+)\)$/)?.[1]);
    if (pid !== target.pid) continue;
    const pair = pairs.get(ordinal),
      trace = cell(row, "event-time")?.value,
      tid = cell(row, "thread")?.fmt?.match(/0x([a-f\d]+)/i)?.[1];
    if (!pair || !trace || !tid) continue;
    if (BigInt("0x" + tid).toString() !== pair.thread)
      throw Error("ClockMarkerThreadMismatch");
    const lo = BigInt(pair.before_ns) - BigInt(trace),
      hi = BigInt(pair.after_ns) - BigInt(trace);
    if (hi < lo) throw Error("InvalidClockBracket");
    if (seen.has(ordinal)) {
      if (seen.get(ordinal) !== trace) throw Error("ConflictingClockMarker");
      continue;
    }
    seen.set(ordinal, trace);
    markers.push({
      ...pair,
      trace_ns: trace,
      offset_lower_ns: String(lo),
      offset_upper_ns: String(hi),
    });
  }
  const lower = markers.reduce(
      (v, m) =>
        v === null || BigInt(m.offset_lower_ns) > v
          ? BigInt(m.offset_lower_ns)
          : v,
      null,
    ),
    upper = markers.reduce(
      (v, m) =>
        v === null || BigInt(m.offset_upper_ns) < v
          ? BigInt(m.offset_upper_ns)
          : v,
      null,
    );
  const result = {
    schema: 1,
    status:
      markers.length < 2 ? "incomplete" : lower > upper ? "unstable" : "mapped",
    target,
    clock: "awake_monotonic_ns",
    offset: "awake timestamp minus trace-relative timestamp",
    offset_lower_ns: lower?.toString() ?? null,
    offset_upper_ns: upper?.toString() ?? null,
    markers,
    unmatched_ordinals: [...pairs.keys()].filter(
      (id) => !markers.some((m) => String(m.ordinal) === id),
    ),
    scope:
      "matching process boot, PID, OS thread and diagnostic ordinal; repeat anchors bound offset over their interval",
  };
  await writeFile(
    directory + "/clock-map.json",
    JSON.stringify(result, null, 2),
  );
  return result;
}
