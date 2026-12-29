import { createReadStream } from "node:fs";
import { createGunzip } from "node:zlib";
import { createInterface } from "node:readline";
export function categoryRow(line) {
  const match = line.match(
    /^\((\d+),'((?:\\.|[^'\\])*)',(-?\d+),(-?\d+),(-?\d+)\)[,;]?$/,
  );
  if (!match) throw Error("Unsupported category SQL tuple");
  const escapes = { 0: "\0", n: "\n", r: "\r", t: "\t", b: "\b", Z: "\x1a" };
  return {
    id: Number(match[1]),
    title: match[2].replace(/\\(.)/gs, (_, c) => escapes[c] ?? c),
  };
}
export async function readCategories(file, consume) {
  const input = createReadStream(file),
    unzip = createGunzip();
  input.on("error", (e) => unzip.destroy(e));
  input.pipe(unzip);
  const lines = createInterface({ input: unzip, crlfDelay: Infinity });
  let inserting = false,
    seen = 0;
  try {
    for await (const line of lines) {
      if (line === "INSERT INTO `category` VALUES") {
        inserting = true;
        continue;
      }
      if (inserting) {
        if (line.length > 4096)
          throw Error("Unexpected category SQL line size");
        consume(categoryRow(line));
        seen++;
        if (line.endsWith(";")) inserting = false;
      }
    }
    if (inserting || !seen) throw Error("Incomplete category SQL");
  } finally {
    lines.close();
    input.destroy();
    unzip.destroy();
  }
}
