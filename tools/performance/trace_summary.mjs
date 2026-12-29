#!/usr/bin/env node
// Summarize xctrace's exported raw filesystem table. Resolve scalar id/ref
// cells; no trace environment metadata is copied into publishable evidence.
import { readFile, writeFile } from "node:fs/promises";
const [input, output] = process.argv.slice(2);
if (!input || !output)
  throw Error("Usage: node trace_summary.mjs filesystem.xml summary.json");
const xml = await readFile(input, "utf8"),
  defs = new Map();
for (const m of xml.matchAll(/<([\w-]+)\b([^>]*?\bid="(\d+)"[^>]*)>/g))
  defs.set(m[3], { fmt: m[2].match(/\bfmt="([^"]*)"/)?.[1], name: m[2].match(/\bname="([^"]*)"/)?.[1] });
for (const m of xml.matchAll(
  /<([\w-]+)\b([^>]*?\bid="(\d+)"[^>]*)>([^<]*)<\/\1>/g,
)) {
  const d = defs.get(m[3]);
  if (d) d.value = m[4];
}
// Backtraces use the same id/ref scheme as scalar cells. Each operation is
// counted once per distinct frame, including inline frames; frames overlap.
const stacks = new Map();
for (const m of xml.matchAll(/<tagged-backtrace\b([^>]*?\bid="(\d+)"[^>]*)>([\s\S]*?)<\/tagged-backtrace>/g)) {
  const names = new Set();
  for (const frame of m[3].matchAll(/<frame\b([^>]*)>/g)) {
    const id = frame[1].match(/\b(?:id|ref)="(\d+)"/)?.[1];
    const name = defs.get(id)?.name;
    if (name) names.add(name);
  }
  stacks.set(m[2], [...names]);
}
function cell(row, tag) {
  const attrs = row.match(new RegExp("<" + tag + "\\b([^>]*)>"))?.[1];
  return defs.get(attrs?.match(/\b(?:id|ref)="(\d+)"/)?.[1]);
}
const int32 = (value) => String(BigInt(value) & 0xffffffffn);
const groups = {};
let rows = 0, missingStacks = 0;
for (const m of xml.matchAll(/<row>([\s\S]*?)<\/row>/g)) {
  const row = m[1],
    call = cell(row, "syscall")?.fmt,
    duration = Number(cell(row, "duration")?.value);
  if (!call || !Number.isFinite(duration))
    throw Error("Unexpected filesystem schema");
  const args = [...row.matchAll(/<kdebug-arg\b([^>]*)>/g)].map(
    (x) => defs.get(x[1].match(/\b(?:id|ref)="(\d+)"/)?.[1])?.value,
  );
  const fullSync = call === "sys_fcntl" && int32(args[1]) === "51";
  const key = fullSync ? "fcntl(F_FULLFSYNC)" : call;
  const g = (groups[key] ??= {
    calls: 0,
    elapsed_total_ns: 0,
    max_ns: 0,
    threads: {},
    descriptors: {},
  });
  const stackId = row.match(/<tagged-backtrace\b[^>]*\b(?:id|ref)="(\d+)"/)?.[1];
  const frames = stacks.get(stackId);
  if (!frames) missingStacks++;
  for (const name of frames ?? []) {
    const f = ((g.frames ??= {})[name] ??= { calls: 0, elapsed_total_ns: 0 });
    f.calls++;
    f.elapsed_total_ns += duration;
  }
  g.calls++;
  g.elapsed_total_ns += duration;
  g.max_ns = Math.max(g.max_ns, duration);
  const thread = cell(row, "thread")?.fmt ?? "unknown";
  g.threads[thread] = (g.threads[thread] ?? 0) + 1;
  if (fullSync || call === "fsync") {
    const fd = int32(args[0]);
    g.descriptors[fd] = (g.descriptors[fd] ?? 0) + 1;
  }
  const errno = Number(cell(row, "syscall-return")?.value ?? NaN);
  if (Number.isFinite(errno) && errno !== 0)
    g.failed_calls = (g.failed_calls ?? 0) + 1;
  if (
    /^(?:sys_)?(?:read|write|pread|pwrite|readv|writev)(?:_nocancel)?$/.test(
      call,
    )
  ) {
    g.descriptor_kind =
      "unclassified; syscall read/write may address sockets or files";
    if (errno === 0 && args.length >= 5) {
      const result = BigInt(args.at(-1));
      if (result >= 0 && result < 1n << 63n)
        g.transferred_bytes = (g.transferred_bytes ?? 0n) + result;
    }
    if (
      /^(?:sys_)?(?:read|write|pread|pwrite)(?:_nocancel)?$/.test(call) &&
      args[2] !== undefined
    )
      g.requested_bytes = (g.requested_bytes ?? 0n) + BigInt(args[2]);
  }
  rows++;
}
const result = {
  rows,
  missing_stacks: missingStacks,
  frame_scope: "inclusive attribution; a syscall can occur under multiple frames; never sum frames as disjoint work",
  units:
    "nanoseconds; syscall elapsed includes kernel execution and waiting; simultaneous threads must not be added as wall-clock time",
  groups: Object.fromEntries(
    Object.entries(groups).sort(
      (a, b) => b[1].elapsed_total_ns - a[1].elapsed_total_ns,
    ),
  ),
};
await writeFile(
  output,
  JSON.stringify(
    result,
    (_k, v) => (typeof v === "bigint" ? v.toString() : v),
    2,
  ),
);
console.log(
  JSON.stringify({
    rows,
    groups: Object.fromEntries(
      Object.entries(result.groups).map(([k, g]) => [
        k,
        {
          calls: g.calls,
          elapsed_total_ns: g.elapsed_total_ns,
          max_ns: g.max_ns,
        },
      ]),
    ),
  }),
);
