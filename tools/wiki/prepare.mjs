import { DatabaseSync } from "node:sqlite";
import {
  readFileSync,
  mkdirSync,
  writeFileSync,
  existsSync,
  unlinkSync,
  renameSync,
} from "node:fs";
import { resolve, join } from "node:path";
import { createReadStream } from "node:fs";
import { createInterface } from "node:readline";
import { hashFile, Lines } from "./io.mjs";
async function* rows(file) {
  for await (const line of createInterface({
    input: createReadStream(file),
    crlfDelay: Infinity,
  }))
    if (line) yield JSON.parse(line);
}
export async function prepare(input, output) {
  const manifest = JSON.parse(readFileSync(join(input, "manifest.json")));
  if (manifest.format !== "burnish-wiki")
    throw Error("Unknown fixture format");
  for (const [name, meta] of Object.entries(manifest.files))
    if ((await hashFile(join(input, name))) !== meta.sha256)
      throw Error(`Changed input: ${name}`);
  if (existsSync(output) || existsSync(output + ".partial"))
    throw Error("Output exists");
  const dir = output + ".partial";
  mkdirSync(dir, { recursive: true });
  const db = new DatabaseSync(join(dir, "working.sqlite"));
  let writer;
  try {
    db.exec(
      "PRAGMA cache_size=-32768; PRAGMA temp_store=FILE; CREATE TABLE docs(id TEXT PRIMARY KEY,kind TEXT,json TEXT); CREATE TABLE edges(source TEXT,type TEXT,target TEXT,PRIMARY KEY(source,type,target));",
    );
    const doc = db.prepare("INSERT INTO docs VALUES(?,?,?)"),
      edge = db.prepare("INSERT INTO edges VALUES(?,?,?)");
    db.exec("BEGIN");
    for await (const d of rows(join(input, "documents.jsonl")))
      doc.run(d.id, d.kind, JSON.stringify(d));
    db.exec("COMMIT;BEGIN");
    for await (const e of rows(join(input, "relations.jsonl")))
      edge.run(e.source, e.type, e.target);
    db.exec("COMMIT");
    if (
      db
        .prepare(
          "SELECT count(*) AS n FROM edges e LEFT JOIN docs s ON s.id=e.source LEFT JOIN docs t ON t.id=e.target WHERE s.id IS NULL OR t.id IS NULL",
        )
        .get().n
    )
      throw Error("Unresolved canonical relation");
    const definitions = ["article", "category"].map((kind) => ({
      kind,
      fields: [
        { name: "title", type: "text", analyzer: "whitespace" },
        { name: "body", type: "text", analyzer: "whitespace" },
        { name: "source_id", type: "i64" },
        { name: "text_bytes", type: "i64" },
        { name: "updated_at", type: "i64" },
      ],
      references: [
        { name: "link_article", target_kind: "article" },
        { name: "link_category", target_kind: "category" },
        { name: "category", target_kind: "category" },
      ],
    }));
    writer = new Lines(join(dir, "input.jsonl"));
    const terms = new Map(
      ["anarchism", "science", "history"].map((x) => [x, 0]),
    );
    for (const r of db.prepare("SELECT * FROM docs ORDER BY id").iterate()) {
      const d = JSON.parse(r.json),
        refs = {};
      const updatedAt =
        d.origin === "page" && d.timestamp
          ? Math.trunc(Date.parse(d.timestamp) / 1000)
          : null;
      if (updatedAt !== null && !Number.isSafeInteger(updatedAt))
        throw Error(`Invalid source timestamp: ${d.id}`);
      for (const e of db
        .prepare(
          "SELECT e.type,e.target,t.kind FROM edges e JOIN docs t ON t.id=e.target WHERE e.source=? ORDER BY e.type,e.target",
        )
        .iterate(d.id)) {
        const field = e.type === "link" ? `link_${e.kind}` : "category";
        (refs[field] ??= []).push({ kind: e.kind, key: e.target });
      }
      const tokens = new Set(
        d.title
          .replace(/[A-Z]/g, (c) => c.toLowerCase())
          .split(/[ \t\n\r\v\f]+/),
      );
      for (const t of terms.keys())
        if (tokens.has(t)) terms.set(t, terms.get(t) + 1);
      writer.put({
        family: "wiki",
        mutation: {
          operation: "put",
          key: { kind: d.kind, key: d.id },
          identity: `wiki:${d.id}`,
          body: {
            fields: {
              title: d.title,
              body: d.text,
              source_id: Number(d.id.split(":").at(-1)),
              text_bytes: Buffer.byteLength(d.text),
              ...(updatedAt !== null ? { updated_at: updatedAt } : {}),
            },
            references: refs,
          },
        },
      });
    }
    const inputMeta = writer.close();
    const checks = [
      {
        name: "all_documents",
        search: { query: { match_all: {} }, limit: 5 },
        count: inputMeta.records,
      },
    ];
    for (const kind of ["article", "category"])
      checks.push({
        name: kind,
        search: { kinds: [kind], query: { match_all: {} }, limit: 5 },
        count: db
          .prepare("SELECT count(*) AS n FROM docs WHERE kind=?")
          .get(kind).n,
      });
    for (const [value, count] of terms)
      checks.push({
        name: `title_term_${value}`,
        search: { query: { term: { field: "title", value } }, limit: 5 },
        count,
      });
    for (const [type, kind] of [
      ["link", "article"],
      ["category", "category"],
    ]) {
      const count = db
        .prepare(
          "SELECT count(DISTINCT e.source) AS n FROM edges e JOIN docs s ON s.id=e.source JOIN docs t ON t.id=e.target WHERE s.kind=? AND t.kind=? AND e.type=?",
        )
        .get("article", kind, type).n;
      checks.push({
        name: `article_${type}_exists`,
        count,
        search: {
          kinds: ["article"],
          query: { match_all: {} },
          limit: 5,
          relations: {
            stages: [
              {
                field: type === "link" ? "link_article" : "category",
                target_kind: kind,
              },
            ],
            conditions: [{ exists: { stage: 0 } }],
            root: 0,
          },
        },
      });
    }
    const result = {
      source_manifest_sha256: await hashFile(join(input, "manifest.json")),
      input: inputMeta,
      definitions,
      checks,
    };
    writeFileSync(
      join(dir, "prepared.json"),
      JSON.stringify(result, null, 2) + "\n",
    );
    db.close();
    unlinkSync(join(dir, "working.sqlite"));
    renameSync(dir, output);
    return result;
  } finally {
    writer?.dispose();
    try {
      db.close();
    } catch {}
  }
}
if (process.argv[1] === new URL(import.meta.url).pathname) {
  if (process.argv.length !== 4)
    throw Error("usage: prepare.mjs fixture output");
  await prepare(resolve(process.argv[2]), resolve(process.argv[3]));
}
