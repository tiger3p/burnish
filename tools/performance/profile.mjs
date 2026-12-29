// xctrace time-profile export reader. ID/ref dictionaries belong to one XML
// export; row counts are sampling observations, never invocation/CPU totals.
import { createInterface } from "node:readline";
import { createReadStream } from "node:fs";
import { readFile, writeFile } from "node:fs/promises";
const decode = (s) =>
  s?.replace(
    /&(?:quot|apos|amp|lt|gt);/g,
    (x) =>
      ({
        "&quot;": '"',
        "&apos;": "'",
        "&amp;": "&",
        "&lt;": "<",
        "&gt;": ">",
      })[x],
  );
const attrs = (s) =>
  Object.fromEntries(
    [...s.matchAll(/([\w-]+)="([^"]*)"/g)].map((m) => [m[1], decode(m[2])]),
  );
export async function summarizeProfile(path, metadata) {
  const targetPids = metadata.targets?.map((p) => p.pid) ?? (metadata.target?.pid ? [metadata.target.pid] : null);
  const wanted = targetPids ? new Set(targetPids) : null;
  const scalar = new Map(),
    frames = new Map(),
    stacks = new Map(),
    threads = {},
    inclusive = new Map(),
    leaves = new Map();
  const uuid = metadata.binary_uuid.match(/UUID: ([\w-]+)/)?.[1];
  if (!uuid || !metadata.dsym_uuid.includes(uuid))
    throw Error("ProfilerSymbolUUIDMismatch");
  const binaryName = metadata.binary_uuid.trim().split("/").at(-1);
  let samples = 0,
    first = null,
    last = null,
    unresolved = 0,
    productFrames = 0,
    missingStacks = 0,
    excludedSamples = 0;
  const input = createReadStream(path),
    lines = createInterface({ input, crlfDelay: Infinity });
  try {
    for await (const line of lines) {
      if (!line.includes("<row>")) continue;
      for (const m of line.matchAll(
        /<(sample-time|tid|pid|path|thread-state)\b([^>]*)>([^<]*)<\/\1>/g,
      )) {
        const a = attrs(m[2]);
        if (a.id) scalar.set(a.id, decode(m[3]));
      }
      for (const m of line.matchAll(
        /<thread\b([^>]*?)(?:\/>|>([\s\S]*?)<\/thread>)/g,
      )) {
        const a = attrs(m[1]);
        if (a.id) {
          const tid = attrs(m[2]?.match(/<tid\b([^>]*)>/)?.[1] ?? "");
          scalar.set("thread:" + a.id, {
            tid: scalar.get(tid.id ?? tid.ref),
            description: a.fmt,
            pid: Number(a.fmt?.match(/\bpid: (\d+)\)/)?.[1]) || null,
          });
        }
      }
      for (const m of line.matchAll(
        /<frame\b([^>]*?)(?:\/>|>([\s\S]*?)<\/frame>)/g,
      )) {
        const a = attrs(m[1]);
        if (!a.id) continue;
        const body = m[2] ?? "",
          b = attrs(body.match(/<binary\b([^>]*)>/)?.[1] ?? "");
        if (b.id && b.UUID) scalar.set("binary:" + b.id, b);
        const binary = b.ref ? scalar.get("binary:" + b.ref) : b;
        const source = body.match(/<source\b([^>]*)>([\s\S]*?)<\/source>/),
          p = attrs(source?.[2].match(/<path\b([^>]*)>/)?.[1] ?? "");
        const frame = {
          name: a.name,
          address: a.addr,
          binary: binary?.name,
          path: scalar.get(p.id ?? p.ref),
          line: source ? Number(attrs(source[1]).line) : null,
        };
        if (binary?.name === binaryName && binary.UUID !== uuid)
          throw Error("TraceBinaryUUIDMismatch");
        frames.set(a.id, frame);
      }
      const bt = line.match(
        /<tagged-backtrace\b([^>]*?)(?:\/>|>([\s\S]*?)<\/tagged-backtrace>)/,
      );
      if (!bt) {
        if (!line.includes("<sentinel/>"))
          throw Error("MissingProfileBacktrace");
        missingStacks++;
        continue;
      }
      const sa = attrs(bt[1]);
      let stack = sa.ref
        ? stacks.get(sa.ref)
        : [...bt[2].matchAll(/<frame\b([^>]*)>/g)].map((m) => {
            const a = attrs(m[1]);
            return frames.get(a.id ?? a.ref);
          });
      if (!stack || stack.some((x) => !x))
        throw Error("UnresolvedProfileReference");
      if (sa.id) stacks.set(sa.id, stack);
      const t = attrs(line.match(/<sample-time\b([^>]*)>/)?.[1] ?? ""),
        time = Number(scalar.get(t.id ?? t.ref));
      if (!Number.isFinite(time)) throw Error("MissingProfileTimestamp");
      const thread = attrs(line.match(/<thread\b([^>]*)>/)?.[1] ?? ""),
        td = scalar.get("thread:" + (thread.id ?? thread.ref));
      if (!td?.tid) throw Error("MissingProfileThread");
      if (wanted && !wanted.has(td.pid)) {
        excludedSamples++;
        continue;
      }
      first = first === null ? time : Math.min(first, time);
      last = last === null ? time : Math.max(last, time);
      const group = (threads[td.tid] ??= { ...td, samples: 0 });
      group.samples++;
      samples++;
      const unique = new Set();
      for (const frame of stack) {
        if (frame.binary === binaryName) {
          productFrames++;
          if (!frame.path || !frame.line) unresolved++;
        }
        const key = JSON.stringify(frame);
        if (!unique.has(key)) {
          inclusive.set(key, (inclusive.get(key) ?? 0) + 1);
          unique.add(key);
        }
      }
      if (stack.length) {
        const k = JSON.stringify(stack[0]);
        leaves.set(k, (leaves.get(k) ?? 0) + 1);
      }
    }
  } finally {
    lines.close();
    input.destroy();
  }
  const entries = (map) =>
    [...map]
      .sort((a, b) => b[1] - a[1])
      .map(([key, samples]) => ({ ...JSON.parse(key), samples }));
  return {
    schema: 1,
    scope: metadata.targets ? "deployment target PIDs; sampled CPU stacks; inclusive frames overlap" : "one target process; sampled CPU stacks; inclusive frames overlap",
    target: metadata.target,
    target_pids: targetPids,
    observed_pids: [...new Set(Object.values(threads).map((t) => t.pid))],
    missing_pids: targetPids?.filter((pid) => !Object.values(threads).some((t) => t.pid === pid)) ?? [],
    excluded_samples: excludedSamples,
    missing_stacks_scope: "export rows without a backtrace; process attribution unavailable",
    uuid,
    samples,
    missing_stacks: missingStacks,
    first_trace_ns: first,
    last_trace_ns: last,
    threads,
    product_frames: productFrames,
    unresolved_product_frames: unresolved,
    leaf: entries(leaves),
    inclusive: entries(inclusive),
  };
}
if (import.meta.url === `file://${process.argv[1]}`) {
  const r = await summarizeProfile(
    process.argv[2],
    JSON.parse(await readFile(process.argv[3], "utf8")),
  );
  await writeFile(process.argv[4], JSON.stringify(r, null, 2));
  console.log(
    JSON.stringify({
      samples: r.samples,
      threads: Object.keys(r.threads).length,
      product_frames: r.product_frames,
      unresolved: r.unresolved_product_frames,
      top: r.leaf.slice(0, 8),
    }),
  );
}
