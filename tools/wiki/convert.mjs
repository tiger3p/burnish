import { DatabaseSync } from "node:sqlite";
import {
  mkdirSync,
  readFileSync,
  writeFileSync,
  renameSync,
  existsSync,
  statfsSync,
  unlinkSync,
} from "node:fs";
import { resolve, dirname, join } from "node:path";
import { readPages } from "./xml.mjs";
import { readCategories } from "./categories.mjs";
import { extract, titleKey } from "./markup.mjs";
import { hashFile, Lines } from "./io.mjs";

export async function convert(configPath, output) {
  const config = JSON.parse(readFileSync(configPath));
  if (
    !Number.isSafeInteger(config.required_free_bytes) ||
    config.required_free_bytes < 0
  )
    throw Error("required_free_bytes must be nonnegative");
  const limit = config.articles ?? null;
  if (limit !== null && (!Number.isSafeInteger(limit) || limit < 1))
    throw Error(
      "articles must be positive or null for root-reachable component",
    );
  if (existsSync(output) || existsSync(output + ".partial"))
    throw Error("Output exists; retain or explicitly remove incomplete output");
  const dir = output + ".partial";
  mkdirSync(dir, { recursive: true });
  const free = statfsSync(dir);
  if (free.bavail * free.bsize < config.required_free_bytes)
    throw Error("Insufficient workspace disk");
  const inputs = [];
  for (const f of config.files) {
    const path = resolve(dirname(configPath), f.path);
    inputs.push({ ...f, path });
  }
  const started = performance.now();
  const cpu = process.cpuUsage();
  const db = new DatabaseSync(join(dir, "working.sqlite"));
  db.exec(`PRAGMA journal_mode=DELETE; PRAGMA synchronous=NORMAL; PRAGMA cache_size=-65536; PRAGMA temp_store=FILE;
  CREATE TABLE pages(id INTEGER PRIMARY KEY,title TEXT,ns INTEGER,revision TEXT,stamp TEXT,body TEXT,redirect TEXT,chosen INTEGER DEFAULT 0);
  CREATE INDEX page_title ON pages(title);
  CREATE TABLE raw_edges(source INTEGER,kind TEXT,target TEXT,PRIMARY KEY(source,kind,target)) WITHOUT ROWID;
  CREATE TABLE edges(source INTEGER,kind TEXT,target INTEGER,PRIMARY KEY(source,kind,target)) WITHOUT ROWID;
  CREATE TABLE unresolved(source INTEGER,kind TEXT,target TEXT,reason TEXT);
  CREATE TABLE queue(seq INTEGER PRIMARY KEY AUTOINCREMENT,id INTEGER UNIQUE);
  CREATE TABLE resolution(title TEXT PRIMARY KEY,target INTEGER,reason TEXT);`);
  const put = db.prepare(
    "INSERT INTO pages(id,title,ns,revision,stamp,body,redirect) VALUES(?,?,?,?,?,?,?)",
  );
  const edge = db.prepare("INSERT OR IGNORE INTO raw_edges VALUES(?,?,?)");
  const outputs = [];
  const outputLines = (name) => {
    const file = new Lines(join(dir, name));
    outputs.push(file);
    return file;
  };
  const stats = {
    pages: 0,
    articles: 0,
    categories: 0,
    redirects: 0,
    duplicate_links: 0,
    unresolved: {},
    raw_edges: 0,
    invalid_category_titles: 0,
  };
  try {
    db.exec("BEGIN");
    for (const input of inputs.filter((f) => f.format !== "category-sql")) {
      if ((await hashFile(input.path, "sha1")) !== input.sha1)
        throw Error(`Source checksum mismatch: ${input.path}`);
      await readPages(
        input.path,
        (p) => {
          const ns = Number(p.ns);
          if (ns !== 0 && ns !== 14) return;
          if (!/^\d+$/.test(p.id) || !Number.isSafeInteger(Number(p.id)))
            throw Error("Invalid page ID");
          const parsed = p.redirect
            ? { text: "", links: [], categories: [], duplicates: 0 }
            : extract(p);
          put.run(
            Number(p.id),
            p.title,
            ns,
            p.revision,
            p.timestamp,
            parsed.text,
            p.redirect ? p.redirect.split("#")[0] : null,
          );
          if (p.redirect) stats.redirects++;
          else if (ns === 0) stats.articles++;
          else stats.categories++;
          for (const target of parsed.links)
            edge.run(Number(p.id), "link", target);
          for (const target of parsed.categories)
            edge.run(Number(p.id), "category", target);
          stats.duplicate_links += parsed.duplicates;
          stats.pages++;
          if (stats.pages % 1000 === 0) {
            db.exec("COMMIT; BEGIN");
            console.error(
              JSON.stringify({
                phase: "parse",
                pages: stats.pages,
                articles: stats.articles,
              }),
            );
          }
        },
        config.max_page_bytes,
      );
    }
    db.exec("COMMIT");
    // Official category rows are real taxonomy entities, not fabricated pages.
    // Negative internal IDs separate cat_id from page_id; export makes the
    // identity namespace explicit.
    const wanted = new Set(
      [
        ...db
          .prepare(
            "SELECT DISTINCT target FROM raw_edges WHERE kind='category'",
          )
          .iterate(),
      ].map((r) => r.target),
    );
    const addCategory = db.prepare(
      "INSERT OR IGNORE INTO pages(id,title,ns,revision,stamp,body,redirect) SELECT ?,?,14,'',?,'',NULL WHERE NOT EXISTS(SELECT 1 FROM pages WHERE title=?)",
    );
    db.exec("BEGIN");
    for (const f of inputs.filter((f) => f.format === "category-sql")) {
      if ((await hashFile(f.path, "sha1")) !== f.sha1)
        throw Error(`Source checksum mismatch: ${f.path}`);
      await readCategories(f.path, (c) => {
        let title;
        try {
          title = titleKey("Category:" + c.title);
        } catch (error) {
          if (typeof error.type !== "string" || !error.type.startsWith("title-"))
            throw error;
          // Invalid taxonomy rows cannot name searchable targets. References
          // retain their raw title and resolve to invalid_title below.
          stats.invalid_category_titles++;
          return;
        }
        if (wanted.has(title)) {
          const added = addCategory.run(-c.id, title, config.date, title);
          stats.categories += Number(added.changes);
        }
      });
    }
    db.exec("COMMIT");
    if (limit !== null && stats.articles < limit)
      throw Error(`Only ${stats.articles} source articles; need ${limit}`);
    const lookup = db.prepare(
      "SELECT id,redirect FROM pages WHERE title=? LIMIT 2",
    );
    const cached = db.prepare(
      "SELECT target,reason FROM resolution WHERE title=?",
    );
    const cache = db.prepare("INSERT OR IGNORE INTO resolution VALUES(?,?,?)");
    function resolveTitle(title) {
      const known = cached.get(title);
      if (known) return known;
      let cursor = title;
      const seen = new Set();
      let result;
      while (true) {
        if (seen.has(cursor)) {
          result = { target: null, reason: "redirect_cycle" };
          break;
        }
        seen.add(cursor);
        let normalized;
        try {
          normalized = titleKey(cursor);
        } catch {
          result = { target: null, reason: "invalid_title" };
          break;
        }
        const matches = lookup.all(normalized);
        if (matches.length > 1) {
          result = { target: null, reason: "ambiguous_source_title" };
          break;
        }
        const p = matches[0];
        if (!p) {
          result = { target: null, reason: "absent_from_source_slice" };
          break;
        }
        if (p.redirect === null) {
          result = { target: p.id, reason: null };
          break;
        }
        cursor = p.redirect;
      }
      for (const x of seen) cache.run(x, result.target, result.reason);
      return result;
    }
    const resolved = db.prepare("INSERT OR IGNORE INTO edges VALUES(?,?,?)"),
      missing = db.prepare("INSERT INTO unresolved VALUES(?,?,?,?)");
    db.exec("BEGIN");
    for (const e of db
      .prepare("SELECT * FROM raw_edges ORDER BY source,kind,target")
      .iterate()) {
      const r = resolveTitle(e.target);
      if (r.target !== null) resolved.run(e.source, e.kind, r.target);
      else {
        missing.run(e.source, e.kind, e.target, r.reason);
        stats.unresolved[r.reason] = (stats.unresolved[r.reason] ?? 0) + 1;
      }
      stats.raw_edges++;
    }
    db.exec("COMMIT");
    // FIFO multi-source breadth-first selection. Roots are explicit reproducible
    // topics; disconnected exhaustion falls back to lowest available page ID.
    const enqueue = db.prepare(
      "INSERT OR IGNORE INTO queue(id) SELECT id FROM pages WHERE id=? AND ns=0 AND redirect IS NULL",
    );
    for (const root of config.roots) {
      const p = resolveTitle(titleKey(root));
      if (p.target === null) throw Error(`Missing root: ${root}`);
      enqueue.run(p.target);
    }
    const next = db.prepare(
      "SELECT seq,id FROM queue WHERE seq>? ORDER BY seq LIMIT 1",
    );
    const choose = db.prepare("UPDATE pages SET chosen=1 WHERE id=?");
    let cursor = 0,
      selected = 0;
    db.exec("BEGIN");
    while (limit === null || selected < limit) {
      let q = next.get(cursor);
      if (!q) {
        if (limit === null) break;
        const p = db
          .prepare(
            "SELECT id FROM pages WHERE ns=0 AND redirect IS NULL AND chosen=0 ORDER BY id LIMIT 1",
          )
          .get();
        if (!p) throw Error("Selection exhausted");
        enqueue.run(p.id);
        q = next.get(cursor);
      }
      cursor = q.seq;
      choose.run(q.id);
      selected++;
      for (const e of db
        .prepare(
          "SELECT target FROM edges WHERE source=? AND kind='link' ORDER BY target",
        )
        .iterate(q.id))
        enqueue.run(e.target);
    }
    db.exec(
      `UPDATE pages SET chosen=1 WHERE ns=14 AND redirect IS NULL AND id IN(SELECT e.target FROM edges e JOIN pages p ON p.id=e.source WHERE p.chosen=1 AND e.kind='category'); COMMIT;`,
    );
    const entityId = (id) =>
      id < 0 ? `${config.wiki}:category:${-id}` : `${config.wiki}:${id}`;
    const docs = outputLines("documents.jsonl"),
      rels = outputLines("relations.jsonl"),
      outside = outputLines("unresolved.jsonl");
    for (const p of db
      .prepare("SELECT * FROM pages WHERE chosen=1 ORDER BY id")
      .iterate())
      docs.put({
        id: entityId(p.id),
        kind: p.ns === 0 ? "article" : "category",
        title: p.title,
        text: p.body,
        revision: p.revision,
        timestamp: p.stamp,
        origin: p.id < 0 ? "category_table" : "page",
        url:
          p.id < 0
            ? `https://en.wikipedia.org/wiki/${encodeURIComponent(p.title)}`
            : `https://en.wikipedia.org/?curid=${p.id}`,
      });
    for (const e of db
      .prepare(
        "SELECT e.* FROM edges e JOIN pages s ON s.id=e.source JOIN pages t ON t.id=e.target WHERE s.chosen=1 AND t.chosen=1 ORDER BY e.source,e.kind,e.target",
      )
      .iterate())
      rels.put({
        source: entityId(e.source),
        type: e.kind,
        target: entityId(e.target),
      });
    for (const e of db
      .prepare(
        "SELECT u.* FROM unresolved u JOIN pages p ON p.id=u.source WHERE p.chosen=1 UNION ALL SELECT e.source,e.kind,p.title,'outside_selection' FROM edges e JOIN pages s ON s.id=e.source JOIN pages p ON p.id=e.target WHERE s.chosen=1 AND p.chosen=0 ORDER BY 1,2,3",
      )
      .iterate())
      outside.put({
        source: entityId(e.source),
        type: e.kind,
        target_title: e.target ?? e.title,
        reason: e.reason ?? e[3],
      });
    stats.resolved_alias_duplicates =
      stats.raw_edges -
      db.prepare("SELECT count(*) AS n FROM unresolved").get().n -
      db.prepare("SELECT count(*) AS n FROM edges").get().n;
    const files = {
      "documents.jsonl": docs.close(),
      "relations.jsonl": rels.close(),
      "unresolved.jsonl": outside.close(),
    };
    const graph = {
      relations_by_type: db
        .prepare(
          "SELECT e.kind,count(*) AS count FROM edges e JOIN pages s ON s.id=e.source JOIN pages t ON t.id=e.target WHERE s.chosen=1 AND t.chosen=1 GROUP BY e.kind",
        )
        .all(),
      top_incoming: db
        .prepare(
          "SELECT t.title,count(*) AS degree FROM edges e JOIN pages s ON s.id=e.source JOIN pages t ON t.id=e.target WHERE s.chosen=1 AND t.chosen=1 GROUP BY e.target ORDER BY degree DESC,t.id LIMIT 20",
        )
        .all(),
      self_links: db
        .prepare(
          "SELECT count(*) AS count FROM edges e JOIN pages p ON p.id=e.source WHERE p.chosen=1 AND e.source=e.target",
        )
        .get().count,
      reciprocal_pairs: db
        .prepare(
          "SELECT count(*) AS count FROM edges e JOIN edges r ON r.source=e.target AND r.target=e.source AND r.kind=e.kind JOIN pages s ON s.id=e.source JOIN pages t ON t.id=e.target WHERE s.chosen=1 AND t.chosen=1 AND e.source<e.target",
        )
        .get().count,
    };
    const manifest = {
      format: "burnish-wiki",
      wiki: config.wiki,
      source_date: config.date,
      license: {
        text: "CC-BY-SA-4.0; source attribution and share-alike apply",
        url: "https://en.wikipedia.org/wiki/Wikipedia:Copyrights",
      },
      parser: {
        name: "wtf_wikipedia",
        version: "10.4.2",
        title_parser: "mediawiki-title@0.7.5",
        siteinfo_sha256: await hashFile(
          new URL("./enwiki-siteinfo.json", import.meta.url),
        ),
        mode: "offline wikitext; no full MediaWiki template/Lua expansion",
      },
      selection: {
        articles: selected,
        requested_articles: limit,
        roots: config.roots,
        method:
          limit === null
            ? "complete multi-source reachable component inside the source slice"
            : "multi-source outgoing BFS; page-ID fallback",
        source_slice: inputs.map(({ path, ...f }) => f),
      },
      source_stats: stats,
      graph,
      files,
    };
    writeFileSync(
      join(dir, "manifest.json"),
      JSON.stringify(manifest, null, 2) + "\n",
    );
    writeFileSync(
      join(dir, "conversion.json"),
      JSON.stringify(
        {
          wall_ms: performance.now() - started,
          cpu: process.cpuUsage(cpu),
          max_rss_kib: process.resourceUsage().maxRSS,
        },
        null,
        2,
      ) + "\n",
    );
    db.close();
    unlinkSync(join(dir, "working.sqlite"));
    renameSync(dir, output);
    return manifest;
  } catch (e) {
    for (const file of outputs) file.dispose();
    try {
      db.close();
    } catch {}
    throw e;
  }
}
if (process.argv[1] === new URL(import.meta.url).pathname) {
  if (process.argv.length !== 4)
    throw Error("usage: node convert.mjs config.json output");
  await convert(resolve(process.argv[2]), resolve(process.argv[3]));
}
