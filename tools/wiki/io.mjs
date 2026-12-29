import { createHash } from "node:crypto";
import { createReadStream, openSync, writeSync, closeSync } from "node:fs";
export async function hashFile(file, algorithm = "sha256") {
  const h = createHash(algorithm);
  for await (const chunk of createReadStream(file)) h.update(chunk);
  return h.digest("hex");
}
export class Lines {
  constructor(path) {
    this.fd = openSync(path, "wx");
    this.hash = createHash("sha256");
    this.bytes = 0;
    this.count = 0;
    this.maxLineBytes = 0;
  }
  put(value) {
    const b = Buffer.from(JSON.stringify(value) + "\n");
    let at = 0;
    while (at < b.length) at += writeSync(this.fd, b, at);
    this.hash.update(b);
    this.bytes += b.length;
    this.maxLineBytes = Math.max(this.maxLineBytes, b.length);
    this.count++;
  }
  dispose() {
    if (this.fd !== null) {
      closeSync(this.fd);
      this.fd = null;
    }
  }
  close() {
    this.dispose();
    return {
      sha256: this.hash.digest("hex"),
      bytes: this.bytes,
      records: this.count,
      max_line_bytes: this.maxLineBytes,
    };
  }
}
