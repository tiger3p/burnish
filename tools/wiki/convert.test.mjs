import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, readFileSync, rmSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { convert } from "./convert.mjs";
import { hashFile } from "./io.mjs";
import { gzipSync } from "node:zlib";
import { prepare } from "./prepare.mjs";
import { extract } from "./markup.mjs";
test("canonical relationships survive redirects, cycles and sampling", async () => {
  const d = mkdtempSync(join(tmpdir(), "wiki-test-"));
  try {
    const page = (id, title, ns, text, redirect = "") =>
      `<page><title>${title}</title><ns>${ns}</ns><id>${id}</id>${redirect ? `<redirect title="${redirect}"/>` : ""}<revision><id>${id + 10}</id><timestamp>2026-01-01T00:00:00Z</timestamp><text>${text}</text></revision></page>`;
    writeFileSync(
      join(d, "source.xml"),
      "<mediawiki>" +
        page(
          1,
          "Alpha",
          0,
          "Hello [[Alias]] and [[Beta|B]]. [[Loop]] [[Missing]] [[FragRedirect]] [[Category:Science]] [[Category:Math]]",
        ) +
        page(2, "Beta", 0, "[[Alpha]] world") +
        page(3, "Alias", 0, "", "Beta") +
        page(4, "Loop", 0, "", "Loop") +
        page(5, "Category:Science", 14, "Science") +
        page(6, "Outside", 0, "Elsewhere") +
        page(7, "FragRedirect", 0, "", "#Section") +
        "</mediawiki>",
    );
    writeFileSync(
      join(d, "category.sql.gz"),
      gzipSync("INSERT INTO `category` VALUES\n(27,'Math',1,0,0),\n(28,'Broken�title',1,0,0);\n"),
    );
    writeFileSync(
      join(d, "config.json"),
      JSON.stringify({
        wiki: "enwiki",
        date: "20260101",
        articles: 2,
        roots: ["Alpha"],
        required_free_bytes: 0,
        max_page_bytes: 10000,
        files: [
          {
            path: "category.sql.gz",
            url: "test",
            sha1: await hashFile(join(d, "category.sql.gz"), "sha1"),
            format: "category-sql",
          },
          {
            path: "source.xml",
            url: "test",
            sha1: await hashFile(join(d, "source.xml"), "sha1"),
          },
        ],
      }),
    );
    const a = await convert(join(d, "config.json"), join(d, "a")),
      b = await convert(join(d, "config.json"), join(d, "b"));
    assert.deepEqual(a, b);
    assert.equal(existsSync(join(d, "a/working.sqlite")), false);
    assert.equal(a.files["documents.jsonl"].records, 4);
    assert.equal(a.files["relations.jsonl"].records, 4);
    const missing = readFileSync(join(d, "a/unresolved.jsonl"), "utf8")
      .trim()
      .split("\n")
      .map(JSON.parse);
    assert.deepEqual(missing.map((x) => x.reason).sort(), [
      "absent_from_source_slice",
      "invalid_title",
      "redirect_cycle",
    ]);
    assert.equal(a.graph.reciprocal_pairs, 1);
    const prepared = await prepare(join(d, "a"), join(d, "prepared"));
    assert.equal(prepared.input.records, 4);
    assert.equal(
      prepared.checks.find((c) => c.name === "article_category_exists").count,
      1,
    );
    const docs = readFileSync(join(d, "a/documents.jsonl"), "utf8")
      .trim()
      .split("\n")
      .map(JSON.parse);
    assert.equal(
      docs.find((x) => x.id === "enwiki:category:27").origin,
      "category_table",
    );
    assert.equal(
      extract({ title: "A", text: "Visible [[Beta|label]]" }).text,
      "Visible label",
    );
  } finally {
    rmSync(d, { recursive: true, force: true });
  }
});

test("reachable selection preserves distinct Unicode titles without a document quota", async () => {
  const d = mkdtempSync(join(tmpdir(), "wiki-unicode-"));
  try {
    const page = (id, title, text) =>
      `<page><title>${title}</title><ns>0</ns><id>${id}</id><revision><id>${id}</id><text>${text}</text></revision></page>`;
    writeFileSync(
      join(d, "source.xml"),
      "<mediawiki>" +
        page(1, "ß", "[[SS]]") +
        page(2, "SS", "[[ß]]") +
        page(3, "Disconnected", "Unconnected") +
        "</mediawiki>",
    );
    writeFileSync(
      join(d, "config.json"),
      JSON.stringify({
        wiki: "enwiki",
        date: "synthetic",
        articles: null,
        roots: ["ß"],
        required_free_bytes: 0,
        max_page_bytes: 10000,
        files: [
          {
            path: "source.xml",
            sha1: await hashFile(join(d, "source.xml"), "sha1"),
          },
        ],
      }),
    );
    const result = await convert(join(d, "config.json"), join(d, "out"));
    assert.equal(result.selection.articles, 2);
    assert.equal(result.files["relations.jsonl"].records, 2);
    const docs = readFileSync(join(d, "out/documents.jsonl"), "utf8")
      .trim()
      .split("\n")
      .map(JSON.parse);
    assert.deepEqual(
      docs.map((d) => d.title),
      ["ß", "SS"],
    );
  } finally {
    rmSync(d, { recursive: true, force: true });
  }
});
