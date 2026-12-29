import { SaxesParser } from "saxes";
import { spawn } from "node:child_process";
import { createReadStream } from "node:fs";

// Only the current page is retained. The caller consumes it before the next
// input chunk is read; malformed XML and decompressor failure are fatal.
export async function readPages(
  file,
  consume,
  maxPageBytes = 16 * 1024 * 1024,
) {
  const child = file.endsWith(".bz2")
    ? spawn("bzip2", ["-dc", file], { stdio: ["ignore", "pipe", "inherit"] })
    : null;
  const completion = child
    ? new Promise((resolve, reject) => {
        child.once("error", reject);
        child.once("close", (code) =>
          code === 0 ? resolve() : reject(Error(`bzip2 exit ${code}`)),
        );
      })
    : null;
  completion?.catch(() => {});
  const input = child?.stdout ?? createReadStream(file);
  input.setEncoding("utf8");
  const parser = new SaxesParser();
  let stack = [],
    page = null,
    bytes = 0;
  parser.on("opentag", (tag) => {
    stack.push(tag.name);
    if (tag.name === "page") {
      page = {
        id: "",
        title: "",
        ns: "",
        revision: "",
        timestamp: "",
        text: "",
        redirect: null,
      };
      bytes = 0;
    }
    if (page && tag.name === "redirect") page.redirect = tag.attributes.title;
  });
  const text = (value) => {
    if (!page) return;
    bytes += Buffer.byteLength(value);
    if (bytes > maxPageBytes)
      throw Error("Page exceeds configured maxPageBytes");
    const key = stack.at(-1),
      parent = stack.at(-2);
    if (key === "id") {
      if (parent === "page") page.id += value;
      else if (parent === "revision") page.revision += value;
    } else if (["title", "ns", "timestamp", "text"].includes(key))
      page[key] += value;
  };
  parser.on("text", text);
  parser.on("cdata", text);
  parser.on("closetag", (tag) => {
    if (tag.name === "page") {
      consume(page);
      page = null;
    }
    stack.pop();
  });
  try {
    for await (const chunk of input) parser.write(chunk);
    parser.close();
    if (completion) await completion;
  } finally {
    input.destroy();
    if (child && child.exitCode === null) child.kill();
  }
}
