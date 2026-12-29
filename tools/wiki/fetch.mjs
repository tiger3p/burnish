import { readFileSync, existsSync, renameSync, statfsSync } from "node:fs";
import { resolve, dirname, join } from "node:path";
import { spawn } from "node:child_process";
import { hashFile } from "./io.mjs";
const file = resolve(process.argv[2]);
const config = JSON.parse(readFileSync(file));
const base = dirname(file);
const stat = statfsSync(base);
const needed = config.files.reduce((s, f) => s + f.bytes, 0);
if (stat.bavail * stat.bsize < needed)
  throw Error("Insufficient download space");
// At most two requests to the dump host. Download bytes are streamed to disk.
let next = 0;
async function worker() {
  while (next < config.files.length) {
    const f = config.files[next++],
      out = join(base, f.name);
    if (!existsSync(out)) {
      await new Promise((ok, fail) => {
        const p = spawn(
          "curl",
          [
            "-L",
            "--fail",
            "--retry",
            "2",
            "-C",
            "-",
            "-sS",
            f.url,
            "-o",
            out + ".partial",
          ],
          { stdio: "inherit" },
        );
        p.on("error", fail);
        p.on("close", (c) =>
          c === 0 ? ok() : fail(Error(`Download failed ${f.name}: ${c}`)),
        );
      });
      if ((await hashFile(out + ".partial", "sha1")) !== f.sha1)
        throw Error(`Checksum mismatch ${f.name}`);
      renameSync(out + ".partial", out);
    } else if ((await hashFile(out, "sha1")) !== f.sha1)
      throw Error(`Checksum mismatch ${f.name}`);
    console.error("verified " + f.name);
  }
}
await Promise.all([worker(), worker()]);
