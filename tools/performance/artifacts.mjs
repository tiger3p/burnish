// Post-run evidence inventory. Database directories are outside this artifact
// boundary. Hashing and inspection run after measurement and server shutdown.
import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import { readdir, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";
export async function inventory(
  directory,
  { failure, scenario, instrument, nodes },
) {
  const required = [
    "host-resources.json",
    "manifest.json",
    "samples.jsonl",
    "summary.json",
    "diagnostics.json",
    "resources.json",
    "resource-summary.json",
    "server.stdout.log",
    "server.stderr.log",
    "loader.stdout.log",
    "loader.stderr.log",
  ];
  if (scenario)
    required.push(
      "seed-input.jsonl",
      "load-input.jsonl",
      "samples.jsonl.results",
      "correctness.json",
    );
  if (scenario?.page_probe_enabled) required.push("samples.jsonl.pages");
  if (instrument)
    required.push(
      "profiler.json",
      "profile.trace",
      "profile-toc.xml",
      "signposts.xml",
      "clock-map.json",
    );
  if (instrument === "Time Profiler")
    required.push("time-profile.xml", "profile-summary.json");
  if (instrument === "File Activity")
    required.push("filesystem.xml", "filesystem-summary.json");
  if (nodes !== 1) required.push("peers.json");
  const files = [];
  async function visit(relative) {
    const path = join(directory, relative),
      info = await stat(path);
    if (info.isDirectory()) {
      for (const child of (await readdir(path)).sort())
        await visit(relative + "/" + child);
      return;
    }
    if (!info.isFile()) return;
    const hash = createHash("sha256");
    for await (const bytes of createReadStream(path)) hash.update(bytes);
    files.push({
      path: relative,
      bytes: info.size,
      sha256: hash.digest("hex"),
    });
  }
  const names = (await readdir(directory)).sort(),
    present = new Set(names);
  for (const name of names) {
    if (name === "artifacts.json") continue;
    const info = await stat(join(directory, name));
    if (info.isFile() || name === "profile.trace" || name === "server.dSYM")
      await visit(name);
  }
  const missing = required.filter((path) => !present.has(path));
  const result = {
    schema: 1,
    status: failure || missing.length ? "partial" : "complete",
    failure: failure ? String(failure) : null,
    missing,
    files,
    scope:
      "run inputs and evidence after shutdown; excludes live database trees",
  };
  await writeFile(
    join(directory, "artifacts.json"),
    JSON.stringify(result, null, 2),
  );
  return result;
}
