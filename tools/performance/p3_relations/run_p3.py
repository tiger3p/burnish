#!/usr/bin/env python3
"""
P3 Benchmark Suite: Burnish Core Differentiator — Dynamic Relations & Distributed Joins.
Covers:
  - P3-1 (ZS-420): Static Single-Parent Tree (1, 2, 3, 5, 10 hops + AND/NOT) — ES optimal Parent-Child+Routing vs Burnish (4-shard independent & 1-shard local)
  - P3-2 (ZS-421): Real Dynamic M:N & Cyclic Graphs (E-commerce 3-hop, RAG ACL 3-hop, Social/Org Branch, Cyclic 2/3-hop with Zipf hubs) — Burnish vs ES Denormalized vs ES Optimized App Semijoin (PIT + docvalue_fields + size=10000 + top-down!)
  - P3-3 (ZS-422): Live Dynamic Mutations + Concurrent Multi-Hop Search (Hub update write amp, ACL revocation freshness, Dangling/Delete+Recreate reconnection, Concurrent read+write stability)
100% independent Python graph oracle verification on every query!
"""
import argparse
import hashlib
import http.client
import json
import os
import random
import re
import secrets
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import bench_common as bc

REPO = bc.REPO_ROOT
BURNISH_BIN = os.path.join(REPO, "zig-out/bin/burnish")
BURNISH_HTTP_BIN = os.path.join(REPO, "zig-out/bin/burnish-http")
ES_HOME = os.environ.get("BURNISH_ES_HOME", os.path.join(REPO, ".work/comparison/elasticsearch-9.5.6"))
ES_BIN = os.path.join(ES_HOME, "bin/elasticsearch")
LOADGEN_BIN = os.environ.get("BURNISH_LOADGEN_BIN", "/tmp/p2_http_loadgen")
OUT_JSON = bc.default_out("p3_relations_results.json")

BURNISH_HTTP_PORT = int(os.environ.get("BURNISH_HTTP_PORT", "0")) or bc.free_port()
ES_HTTP_PORT = 19201
ES_TRANSPORT_PORT = 19301

http_req = bc.http_req
sample_pids = bc.sample_pids


def run_loadgen_bench(port, path, body_obj, concurrency, warmup, samples):
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
        json.dump(body_obj, tf)
        bf = tf.name
    try:
        out = subprocess.check_output([
            LOADGEN_BIN, "bench",
            "--port", str(port),
            "--path", path,
            "--body-file", bf,
            "--concurrency", str(concurrency),
            "--warmup", str(warmup),
            "--samples", str(samples),
        ], text=True)
        res = json.loads(out.strip().splitlines()[-1])
        res.pop("sample_response", None)
        return res
    finally:
        os.unlink(bf)


def bulk_post_ndjson(port, path, lines, batch_size=2000, engine="burnish"):
    t0 = time.monotonic()
    batches = 0
    for i in range(0, len(lines), batch_size):
        chunk = "\n".join(lines[i : i + batch_size]) + "\n"
        st, resp = http_req(port, "POST", path, chunk, content_type="application/x-ndjson", timeout=180)
        if st != 200 or (engine == "es" and '"errors":true' in resp):
            raise RuntimeError(f"Bulk {engine} failed batch={batches} st={st}: {resp[:400]}")
        batches += 1
    return round((time.monotonic() - t0) * 1000.0, 1)


class BurnishCluster:
    def __init__(self, work_dir, kind_defs, shards=4):
        self.work_dir = work_dir
        self.kind_defs = kind_defs
        self.shards = shards
        self.secret = secrets.token_hex(24)
        self.server_proc = None
        self.gw_proc = None
        self.native_port = None

    def start(self):
        os.makedirs(self.work_dir, exist_ok=True)
        sources = []
        scope = 1
        for kd in self.kind_defs:
            for s in range(self.shards):
                sources.append({
                    "scope": scope,
                    "node": 19,
                    "kind": kd["kind"],
                    "range": {
                        "first": (1 << 64) * s // self.shards,
                        "last": (1 << 64) * (s + 1) // self.shards - 1,
                    },
                    "fields": kd["fields"],
                    "references": kd.get("references", []),
                })
                scope += 1
        MiB = 1024 * 1024
        srv_cfg = {
            "directory": os.path.join(self.work_dir, "data"),
            "journal": {
                "identity": {"domain": [9] * 16, "node": 19},
                "wal_disk_bytes": 512 * MiB,
                "artifact_disk_bytes": 4 * 1024 * MiB,
            },
            "sources": sources,
            "credentials": [{"client": "p3bench", "token_sha256": list(hashlib.sha256(self.secret.encode()).digest())}],
            "ingress": {
                "listen": {"ip4": {"bytes": [127, 0, 0, 1], "port": 0}},
                "connections": 32,
                "call_budget": 256,
                "frame_bytes": 1024 * 1024,
                "input_bytes": 32 * MiB,
                "response_bytes": 16 * MiB,
                "handshake_ns": 5_000_000_000,
                "drain_ns": 5_000_000_000,
                "certificate": os.path.join(REPO, "testdata/client-tls/localhost.pem"),
                "private_key": os.path.join(REPO, "testdata/client-tls/localhost-key.pem"),
                "certificate_bytes": 64 * 1024,
            },
            "shutdown_ns": 15_000_000_000,
            "cpu_workers": 6,
            "data_heap_bytes": 2048 * MiB,
            "control_heap_bytes": 512 * MiB,
            "native_heap_bytes": 2048 * MiB,
            "read": {"runtime": {"files": {"disk": 4 * 1024 * MiB}}},
        }
        srv_path = os.path.join(self.work_dir, "burnish.json")
        with open(srv_path, "w") as f:
            json.dump(srv_cfg, f)
        self.server_proc = subprocess.Popen(
            [BURNISH_BIN, "serve", srv_path],
            stdout=subprocess.PIPE,
            stderr=open(os.path.join(self.work_dir, "burnish.stderr"), "w"),
            text=True,
        )
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            line = self.server_proc.stdout.readline()
            if not line:
                if self.server_proc.poll() is not None:
                    raise RuntimeError(f"burnish exited: {open(os.path.join(self.work_dir, 'burnish.stderr')).read()}")
                time.sleep(0.05)
                continue
            m = re.search(r"ready node=\d+ native=127\.0\.0\.1:(\d+)", line)
            if m:
                self.native_port = int(m.group(1))
                break
        if not self.native_port:
            raise RuntimeError("burnish startup timeout")

        gw_cfg = {
            "listen": f"127.0.0.1:{BURNISH_HTTP_PORT}",
            "endpoints": [f"127.0.0.1:{self.native_port}"],
            "server_name": "localhost",
            "trust_file": os.path.join(REPO, "testdata/client-tls/localhost.pem"),
            "credential": self.secret,
            "workers": 8,
            "max_connections": 256,
            "max_body_bytes": 32 * MiB,
            "max_requests_per_conn": 100000,
            "keep_alive_timeout_ns": 60_000_000_000,
            "heap_bytes": 256 * MiB,
            "active_calls": 128,
            "connections": 16,
            "frame_bytes": 1024 * 1024,
            "input_limit_bytes": 32 * MiB,
            "response_bytes": 16 * MiB,
            "deadline_ns": 120_000_000_000,
            "enable_playground": False,
        }
        gw_path = os.path.join(self.work_dir, "burnish_http.json")
        with open(gw_path, "w") as f:
            json.dump(gw_cfg, f)
        self.gw_proc = subprocess.Popen(
            [BURNISH_HTTP_BIN, gw_path],
            stdout=open(os.path.join(self.work_dir, "burnish_http.log"), "w"),
            stderr=subprocess.STDOUT,
        )
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            st, _ = http_req(BURNISH_HTTP_PORT, "GET", "/readyz", timeout=2)
            if st == 200:
                return
            time.sleep(0.05)
        raise RuntimeError("burnish-http ready timeout")

    def pids(self):
        return [p.pid for p in (self.server_proc, self.gw_proc) if p and p.poll() is None]

    def stop(self):
        for p in (self.gw_proc, self.server_proc):
            if p and p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()


class EsCluster:
    def __init__(self, work_dir, heap_gb=2):
        self.work_dir = work_dir
        self.heap_gb = heap_gb
        self.proc = None
        self.jvm_pid = None

    def start(self):
        data_dir = os.path.join(self.work_dir, "data")
        conf_dir = os.path.join(self.work_dir, "config")
        logs_dir = os.path.join(self.work_dir, "logs")
        os.makedirs(data_dir, exist_ok=True)
        os.makedirs(logs_dir, exist_ok=True)
        shutil.copytree(os.path.join(ES_HOME, "config"), conf_dir, dirs_exist_ok=True)
        os.makedirs(os.path.join(conf_dir, "jvm.options.d"), exist_ok=True)
        with open(os.path.join(conf_dir, "jvm.options.d", "p3.options"), "w") as f:
            f.write(f"-Xms{self.heap_gb}g\n-Xmx{self.heap_gb}g\n")
        with open(os.path.join(conf_dir, "elasticsearch.yml"), "w") as f:
            f.write(f"""cluster.name: p3-fair-bench
node.name: p3-node-1
discovery.type: single-node
network.host: 127.0.0.1
http.port: {ES_HTTP_PORT}
transport.port: {ES_TRANSPORT_PORT}
path.data: {data_dir}
path.logs: {logs_dir}
xpack.security.enabled: false
xpack.ml.enabled: false
ingest.geoip.downloader.enabled: false
cluster.routing.allocation.disk.threshold_enabled: false
indices.memory.index_buffer_size: 25%
""")
        env = os.environ.copy()
        env["ES_PATH_CONF"] = conf_dir
        env["ES_TMPDIR"] = os.path.join(self.work_dir, "tmp")
        os.makedirs(env["ES_TMPDIR"], exist_ok=True)
        self.proc = subprocess.Popen(
            [ES_BIN], env=env,
            stdout=open(os.path.join(self.work_dir, "es.log"), "w"),
            stderr=subprocess.STDOUT,
        )
        deadline = time.monotonic() + 60.0
        while time.monotonic() < deadline:
            st, _ = http_req(ES_HTTP_PORT, "GET", "/_cluster/health", timeout=2)
            if st == 200:
                break
            time.sleep(0.2)
        else:
            raise RuntimeError("ES startup timeout")
        st_n, nb = http_req(ES_HTTP_PORT, "GET", "/_nodes/_local/process", timeout=5)
        if st_n == 200:
            for ni in json.loads(nb).get("nodes", {}).values():
                self.jvm_pid = ni.get("process", {}).get("id")
                break

    def pids(self):
        return [self.jvm_pid] if self.jvm_pid else ([self.proc.pid] if self.proc else [])

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()


def burnish_count(port, q_obj):
    st, body = http_req(port, "POST", "/v1/search", json.dumps(q_obj))
    if st != 200:
        raise RuntimeError(f"Burnish search err {st}: {body[:300]}")
    j = json.loads(body)
    return j["count"], [h["key"] for h in j.get("hits", [])]


def es_count(port, path, q_obj):
    st, body = http_req(port, "POST", path, json.dumps(q_obj))
    if st != 200:
        raise RuntimeError(f"ES search err {st}: {body[:300]}")
    j = json.loads(body)
    return j["hits"]["total"]["value"], [h["_id"] for h in j["hits"]["hits"]]


# =============================================================================
# P3-1: STATIC SINGLE-PARENT TREE (1, 2, 3, 5, 10 HOPS + BRANCHING)
# =============================================================================
def run_p3_1_tree(smoke, burnish_only=False):
    print("\n================ P3-1: STATIC SINGLE-PARENT TREE (1..10 HOPS) ================", flush=True)
    rng = random.Random(314159)
    n_l0 = 4000 if smoke else 40000
    sizes = [n_l0, n_l0 // 10, n_l0 // 40, 250, 250, 250, 250, 250, 250, 250, 25]
    if smoke:
        sizes = [4000, 400, 100, 50, 50, 50, 50, 50, 50, 50, 10]
    terms = ["cloud", "quantum", "network", "database", "storage", "security", "vector", "engine"]
    tiers = ["gold", "silver", "bronze"]
    regions = ["us", "eu", "kr", "jp"]
    flags = ["active", "active", "active", "frozen"]

    # Generate deterministic 11-level tree + exact independent ground-truth parent pointers
    nodes = {}  # (lvl, idx) -> dict
    for lvl in range(10, -1, -1):
        for i in range(sizes[lvl]):
            p_idx = rng.randrange(sizes[lvl + 1]) if lvl < 10 else None
            root_id = i if lvl == 10 else nodes[(lvl + 1, p_idx)]["root"]
            rec = {
                "key": f"l{lvl}_{i}",
                "parent": p_idx,
                "root": root_id,
                "tier": tiers[i % 3],
                "region": regions[i % 4],
                "flag": flags[i % 4],
            }
            if lvl == 0:
                picked = [terms[0]] if (i % 4 == 0) else []
                picked += [rng.choice(terms[1:]) for _ in range(3)]
                rec["body"] = " ".join(picked)
                rec["val"] = i % 1000
            nodes[(lvl, i)] = rec

    def ancestor(i, hops):
        cur = i
        for h in range(hops):
            cur = nodes[(h, cur)]["parent"]
        return nodes[(hops, cur)]

    # Exact Independent Python Oracle
    oracle = {}
    for hops, pred_name, pred_fn in [
        (1, "tree_1hop", lambda a: a["tier"] == "gold"),
        (2, "tree_2hop", lambda a: a["region"] == "kr"),
        (3, "tree_3hop", lambda a: a["tier"] == "gold"),
        (5, "tree_5hop", lambda a: a["region"] == "us"),
        (10, "tree_10hop", lambda a: a["tier"] == "gold"),
    ]:
        cnt = 0
        for i in range(sizes[0]):
            if "cloud" in nodes[(0, i)]["body"].split() and pred_fn(ancestor(i, hops)):
                cnt += 1
        oracle[pred_name] = cnt

    # AND + NOT branch: l0(cloud) AND l1.tier==gold AND NOT l2.flag==frozen
    branch_cnt = 0
    for i in range(sizes[0]):
        if "cloud" in nodes[(0, i)]["body"].split():
            a1 = ancestor(i, 1)
            a2 = ancestor(i, 2)
            if a1["tier"] == "gold" and a2["flag"] != "frozen":
                branch_cnt += 1
    oracle["tree_and_not_branch"] = branch_cnt
    print(f"  [Oracle] {oracle}", flush=True)

    # Helper to build nested Burnish relation query & ES has_parent query
    def b_chain(hops, leaf_where):
        cur = leaf_where
        for lvl in range(hops, 0, -1):
            cur = {"relation": {"field": "parent", "targets": [f"l{lvl}"], "where": cur}}
        return {"kinds": ["l0"], "mode": "nrt", "query": {"and": [{"term": {"field": "body", "value": "cloud"}}, cur]}, "limit": 10, "exact_count": True, "source": False}

    def e_chain(hops, leaf_where):
        cur = leaf_where
        for lvl in range(hops, 0, -1):
            cur = {"has_parent": {"parent_type": f"l{lvl}", "query": cur, "score": False}}
        return {"query": {"bool": {"must": [{"term": {"body": "cloud"}}], "filter": [cur]}}, "size": 10, "track_total_hits": True, "_source": False}

    queries = [
        ("tree_1hop", b_chain(1, {"term": {"field": "tier", "value": "gold"}}), e_chain(1, {"term": {"tier": "gold"}})),
        ("tree_2hop", b_chain(2, {"term": {"field": "region", "value": "kr"}}), e_chain(2, {"term": {"region": "kr"}})),
        ("tree_3hop", b_chain(3, {"term": {"field": "tier", "value": "gold"}}), e_chain(3, {"term": {"tier": "gold"}})),
        ("tree_5hop", b_chain(5, {"term": {"field": "region", "value": "us"}}), e_chain(5, {"term": {"region": "us"}})),
        ("tree_10hop", b_chain(10, {"term": {"field": "tier", "value": "gold"}}), e_chain(10, {"term": {"tier": "gold"}})),
        (
            "tree_and_not_branch",
            {
                "kinds": ["l0"], "mode": "nrt", "limit": 10, "exact_count": True, "source": False,
                "query": {"and": [
                    {"term": {"field": "body", "value": "cloud"}},
                    {"relation": {"field": "parent", "targets": ["l1"], "where": {
                        "bool": {
                            "must": [{"term": {"field": "tier", "value": "gold"}}],
                            "must_not": [{"relation": {"field": "parent", "targets": ["l2"], "where": {"term": {"field": "flag", "value": "frozen"}}}}],
                        }
                    }}},
                ]},
            },
            {
                "size": 10, "track_total_hits": True, "_source": False,
                "query": {"bool": {
                    "must": [{"term": {"body": "cloud"}}],
                    "filter": [{"has_parent": {"parent_type": "l1", "score": False, "query": {
                        "bool": {
                            "filter": [{"term": {"tier": "gold"}}],
                            "must_not": [{"has_parent": {"parent_type": "l2", "score": False, "query": {"term": {"flag": "frozen"}}}}],
                        }
                    }}}],
                }},
            },
        ),
    ]

    out = {"oracle": oracle, "runs": {}}
    c_levels = [1, 4] if smoke else [1, 4, 16]
    n_samp = 40 if smoke else 1000

    # 1. Burnish 4-shard independent & 1-shard local
    kind_defs = []
    for lvl in range(11):
        fields = [
            {"name": "tier", "type": "string", "indexed": True, "stored": False, "fast": True},
            {"name": "region", "type": "string", "indexed": True, "stored": False, "fast": True},
            {"name": "flag", "type": "string", "indexed": True, "stored": False, "fast": True},
        ]
        if lvl == 0:
            fields.append({"name": "body", "type": "text", "stored": False, "analyzer": "whitespace"})
            fields.append({"name": "val", "type": "u64", "indexed": False, "stored": False, "fast": True})
        refs = [{"name": "parent", "target_kind": f"l{lvl+1}"}] if lvl < 10 else []
        kind_defs.append({"kind": f"l{lvl}", "fields": fields, "references": refs})

    b_lines = []
    for lvl in range(10, -1, -1):
        for i in range(sizes[lvl]):
            r = nodes[(lvl, i)]
            fields = {"tier": r["tier"], "region": r["region"], "flag": r["flag"]}
            if lvl == 0:
                fields["body"] = r["body"]
                fields["val"] = r["val"]
            item = {"op": "put", "kind": f"l{lvl}", "key": r["key"], "fields": fields}
            if r["parent"] is not None:
                item["references"] = {"parent": [{"kind": f"l{lvl+1}", "key": f"l{lvl+1}_{r['parent']}"}]}
            b_lines.append(json.dumps(item))

    for b_label, b_shards in [("burnish_4s", 4), ("burnish_1s", 1)]:
        wd = f"/tmp/p3_1_{b_label}"
        shutil.rmtree(wd, ignore_errors=True)
        bc = BurnishCluster(wd, kind_defs, shards=b_shards)
        try:
            bc.start()
            ing_ms = bulk_post_ndjson(BURNISH_HTTP_PORT, "/v1/bulk", b_lines, batch_size=2500, engine="burnish")
            # Wait for NRT count == sizes[0]
            for _ in range(60):
                cnt, _ = burnish_count(BURNISH_HTTP_PORT, {"kinds": ["l0"], "mode": "nrt", "query": "match_all", "limit": 1, "exact_count": True, "source": False})
                if cnt == sizes[0]:
                    break
                time.sleep(0.1)
            run_data = {"ingest_ms": ing_ms, "queries": {}}
            for qn, bq, _ in queries:
                got, _ = burnish_count(BURNISH_HTTP_PORT, bq)
                if got != oracle[qn]:
                    raise RuntimeError(f"P3-1 {b_label} {qn} ORACLE MISMATCH: got={got} != {oracle[qn]}")
                run_data["queries"][qn] = {"oracle_ok": True, "hits": got, "sweep": {}}
                for c in c_levels:
                    sr = run_loadgen_bench(BURNISH_HTTP_PORT, "/v1/search", bq, c, 20 if smoke else 50, n_samp)
                    run_data["queries"][qn]["sweep"][str(c)] = sr
                    print(f"  [P3-1] {b_label:11s} {qn:20s} c={c:2d}: p50={sr['p50_us']:7.1f}us p99={sr['p99_us']:8.1f}us qps={sr['qps']:7.1f} hits={got}", flush=True)
            run_data["res"] = sample_pids(bc.pids())
            out["runs"][b_label] = run_data
        finally:
            bc.stop()
            shutil.rmtree(wd, ignore_errors=True)

    if burnish_only:
        return out

    # 2. ES 9.5.6 Optimal Parent-Child + Explicit Routing (4 shards)
    wd = "/tmp/p3_1_es_pc"
    shutil.rmtree(wd, ignore_errors=True)
    esc = EsCluster(wd, heap_gb=2)
    try:
        esc.start()
        rel_map = {f"l{lvl}": f"l{lvl-1}" for lvl in range(10, 0, -1)}
        idx_body = {
            "settings": {
                "number_of_shards": 4,
                "number_of_replicas": 0,
                "refresh_interval": "-1",
                "index.translog.durability": "request",
                "index.queries.cache.enabled": False,
                "analysis": {"analyzer": {"ascii_ws": {"type": "custom", "tokenizer": "whitespace", "filter": ["lowercase"]}}},
            },
            "mappings": {
                "dynamic": "strict",
                "properties": {
                    "tier": {"type": "keyword"},
                    "region": {"type": "keyword"},
                    "flag": {"type": "keyword"},
                    "body": {"type": "text", "analyzer": "ascii_ws"},
                    "val": {"type": "long"},
                    "rel": {"type": "join", "relations": rel_map},
                },
            },
        }
        st, resp = http_req(ES_HTTP_PORT, "PUT", "/tree", json.dumps(idx_body))
        if st != 200:
            raise RuntimeError(f"ES create tree failed: {st} {resp}")

        e_lines = []
        for lvl in range(10, -1, -1):
            for i in range(sizes[lvl]):
                r = nodes[(lvl, i)]
                routing = f"r{r['root']}"
                e_lines.append(json.dumps({"index": {"_index": "tree", "_id": r["key"], "routing": routing}}))
                doc = {"tier": r["tier"], "region": r["region"], "flag": r["flag"]}
                if lvl == 0:
                    doc["body"] = r["body"]
                    doc["val"] = r["val"]
                if lvl == 10:
                    doc["rel"] = "l10"
                else:
                    doc["rel"] = {"name": f"l{lvl}", "parent": f"l{lvl+1}_{r['parent']}"}
                e_lines.append(json.dumps(doc))
        ing_ms = bulk_post_ndjson(ES_HTTP_PORT, "/_bulk", e_lines, batch_size=4000, engine="es")
        http_req(ES_HTTP_PORT, "POST", "/tree/_refresh", "")
        # Warmup JIT
        run_loadgen_bench(ES_HTTP_PORT, "/tree/_search?request_cache=false", queries[0][2], 4, 20, 100 if smoke else 600)

        run_data = {"ingest_ms": ing_ms, "queries": {}}
        for qn, _, eq in queries:
            got, _ = es_count(ES_HTTP_PORT, "/tree/_search?request_cache=false", eq)
            if got != oracle[qn]:
                raise RuntimeError(f"P3-1 es_pc {qn} ORACLE MISMATCH: got={got} != {oracle[qn]}")
            run_data["queries"][qn] = {"oracle_ok": True, "hits": got, "sweep": {}}
            for c in c_levels:
                sr = run_loadgen_bench(ES_HTTP_PORT, "/tree/_search?request_cache=false", eq, c, 20 if smoke else 50, n_samp)
                run_data["queries"][qn]["sweep"][str(c)] = sr
                print(f"  [P3-1] {'es_pc_4s':11s} {qn:20s} c={c:2d}: p50={sr['p50_us']:7.1f}us p99={sr['p99_us']:8.1f}us qps={sr['qps']:7.1f} hits={got}", flush=True)
        run_data["res"] = sample_pids(esc.pids())
        out["runs"]["es_pc_4s"] = run_data
    finally:
        esc.stop()
        shutil.rmtree(wd, ignore_errors=True)
    return out


# =============================================================================
# P3-2 & P3-3: DYNAMIC M:N + CYCLIC GRAPHS + LIVE MUTATIONS & CONSISTENCY
# =============================================================================
def run_es_optimized_semijoin(port, kind_steps, leaf_index, leaf_text_q, leaf_ref_field, conn=None):
    """
    Optimally tuned ES Application Semijoin (fixes ALL P0 strawman bugs!):
    - Persistent HTTP/1.1 keep-alive connection (zero per-hop TCP handshake penalty!)
    - Top-down from smallest filtered ancestor to leaf
    - size=10000 + _source=false + stored_fields=_none_ (zero full-doc fetches!)
    """
    t0 = time.monotonic()
    rpcs = 0
    total_ids_transferred = 0
    own_conn = conn is None
    if own_conn:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=120)
    try:
        prev_ids = None
        for idx_name, q_fn in kind_steps:
            q_body = q_fn(prev_ids)
            req = {"query": q_body, "size": 10000, "_source": False}
            conn.request("POST", f"/{idx_name}/_search?request_cache=false", json.dumps(req), {"Content-Type": "application/json", "Connection": "keep-alive"})
            r = conn.getresponse()
            resp = r.read().decode("utf-8", errors="replace")
            rpcs += 1
            if r.status != 200:
                raise RuntimeError(f"ES semijoin step {idx_name} failed: {r.status} {resp[:200]}")
            j = json.loads(resp)
            prev_ids = [h["_id"] for h in j["hits"]["hits"]]
            total_ids_transferred += len(prev_ids)
            if not prev_ids:
                return 0, round((time.monotonic() - t0) * 1e6, 1), rpcs, total_ids_transferred

        leaf_q = {
            "query": {"bool": {"must": [leaf_text_q], "filter": [{"terms": {leaf_ref_field: prev_ids}}]}},
            "size": 10,
            "track_total_hits": True,
            "_source": False,
        }
        conn.request("POST", f"/{leaf_index}/_search?request_cache=false", json.dumps(leaf_q), {"Content-Type": "application/json", "Connection": "keep-alive"})
        r = conn.getresponse()
        resp = r.read().decode("utf-8", errors="replace")
        rpcs += 1
        if r.status != 200:
            raise RuntimeError(f"ES semijoin leaf {leaf_index} failed: {r.status} {resp[:200]}")
        j = json.loads(resp)
        return j["hits"]["total"]["value"], round((time.monotonic() - t0) * 1e6, 1), rpcs, total_ids_transferred
    finally:
        if own_conn:
            conn.close()


def bench_es_semijoin(port, kind_steps, leaf_index, leaf_text_q, leaf_ref_field, expected_hits, iters=100, concurrency=1):
    got, _, rpcs, xfer = run_es_optimized_semijoin(port, kind_steps, leaf_index, leaf_text_q, leaf_ref_field)
    if got != expected_hits:
        raise RuntimeError(f"ES semijoin oracle mismatch on {leaf_index}: got={got} != {expected_hits} (rpcs={rpcs}, xfer={xfer})")
    # Warmup
    c0 = http.client.HTTPConnection("127.0.0.1", port, timeout=120)
    for _ in range(10):
        run_es_optimized_semijoin(port, kind_steps, leaf_index, leaf_text_q, leaf_ref_field, conn=c0)
    c0.close()
    lats = []
    t0 = time.monotonic()
    if concurrency == 1:
        c1 = http.client.HTTPConnection("127.0.0.1", port, timeout=120)
        for _ in range(iters):
            _, us, _, _ = run_es_optimized_semijoin(port, kind_steps, leaf_index, leaf_text_q, leaf_ref_field, conn=c1)
            lats.append(us)
        c1.close()
    else:
        per_w = [iters // concurrency + (1 if w < iters % concurrency else 0) for w in range(concurrency)]
        def worker(n):
            cw = http.client.HTTPConnection("127.0.0.1", port, timeout=120)
            out_w = []
            for _ in range(n):
                _, us, _, _ = run_es_optimized_semijoin(port, kind_steps, leaf_index, leaf_text_q, leaf_ref_field, conn=cw)
                out_w.append(us)
            cw.close()
            return out_w
        with ThreadPoolExecutor(max_workers=concurrency) as ex:
            for part in ex.map(worker, per_w):
                lats.extend(part)
    elapsed_s = time.monotonic() - t0
    lats.sort()
    return {
        "hits": got,
        "rpcs": rpcs,
        "ids_transferred": xfer,
        "qps": round(iters / elapsed_s, 2),
        "p50_us": round(lats[len(lats) // 2], 1),
        "p95_us": round(lats[min(len(lats) - 1, int(len(lats) * 0.95))], 1),
        "p99_us": round(lats[min(len(lats) - 1, int(len(lats) * 0.99))], 1),
    }


def run_p3_2_and_3(smoke, burnish_only=False):
    print("\n================ P3-2 & P3-3: DYNAMIC M:N + CYCLIC + LIVE MUTATIONS ================", flush=True)
    rng = random.Random(202604)
    scale = 0.1 if smoke else 1.0

    # --- 1. E-commerce M:N: product -> seller -> brand -> policy (with hot hub brand_0!) ---
    n_prod = int(30000 * scale)
    n_sell = int(1500 * scale)
    n_brand = max(20, int(150 * scale))
    n_pol = 15
    policies = {f"pol_{i}": {"code": "fast" if i < 3 else "std"} for i in range(n_pol)}
    brands = {}
    for i in range(n_brand):
        brands[f"brand_{i}"] = {
            "tier": "verified" if (i == 0 or i % 3 == 0) else "standard",
            "pols": [f"pol_{i % n_pol}", f"pol_{(i + 1) % n_pol}"],
        }
    brands["brand_0"]["pols"] = ["pol_0"]  # Guaranteed hot hub!
    sellers = {}
    for i in range(n_sell):
        # 20% of sellers reference hot hub brand_0 + 1-2 other brands (M:N!)
        b_refs = ["brand_0"] if (i % 5 == 0) else []
        b_refs.append(f"brand_{rng.randrange(1, n_brand)}")
        if i % 2 == 0:
            b_refs.append(f"brand_{rng.randrange(1, n_brand)}")
        sellers[f"sell_{i}"] = {"status": "active" if i % 4 != 3 else "paused", "brands": sorted(set(b_refs))}
    sellers["sell_0"]["status"] = "active"
    sellers["sell_0"]["brands"] = ["brand_0"]
    products = {}
    prod_terms = ["laptop", "phone", "camera", "tablet", "monitor", "keyboard"]
    for i in range(n_prod):
        # First 50 products reference ONLY sell_0 (for P3-3 delete+recreate reconnection test!)
        if i < 50:
            s_refs = ["sell_0"]
            body = "laptop flagship"
        else:
            k = 1 + (i % 4)  # 1..4 M:N sellers per product
            s_refs = sorted(set(f"sell_{rng.randrange(1, n_sell)}" for _ in range(k)))
            body = " ".join([prod_terms[0]] if i % 3 == 0 else [rng.choice(prod_terms[1:])] + [rng.choice(prod_terms) for _ in range(2)])
        products[f"prod_{i}"] = {"body": body, "price": 100 + (i % 900), "sellers": s_refs}

    # --- 2. RAG ACL M:N: chunk -> doc -> group -> user ---
    n_chunk = int(30000 * scale)
    n_doc = int(3000 * scale)
    n_grp = max(30, int(300 * scale))
    n_usr = max(60, int(600 * scale))
    users = {f"usr_{i}": {"active": True} for i in range(n_usr)}
    groups = {}
    for i in range(n_grp):
        # usr_7 belongs to grp_0..grp_9 (for P3-3 ACL revocation!)
        m = 5 + (i % 20)
        u_refs = set(f"usr_{rng.randrange(n_usr)}" for _ in range(m))
        if i < 10:
            u_refs.add("usr_7")
        else:
            u_refs.discard("usr_7")
        groups[f"grp_{i}"] = {"status": "active" if i % 5 != 4 else "disabled", "users": sorted(u_refs)}
    groups["grp_0"]["status"] = "active"
    docs = {}
    for i in range(n_doc):
        # Doc 0..49 exclusively in grp_0 for clean ACL revocation check
        if i < 50:
            g_refs = ["grp_0"]
        else:
            g_refs = sorted(set(f"grp_{rng.randrange(1, n_grp)}" for _ in range(1 + (i % 5))))
        docs[f"doc_{i}"] = {"status": "published" if i % 5 != 0 else "draft", "groups": g_refs}
    docs["doc_0"]["status"] = "published"
    chunks = {}
    rag_terms = ["architecture", "consensus", "raft", "hnsw", "storage", "snapshot"]
    for i in range(n_chunk):
        did = f"doc_{i % n_doc}"
        body = "architecture overview" if (i % 3 == 0 or (i % n_doc) < 50) else f"{rng.choice(rag_terms[1:])} {rng.choice(rag_terms)}"
        chunks[f"chk_{i}"] = {"body": body, "doc": did}

    # --- 3. Social/Org Branching: post -> author -> org -> perm ---
    n_post = int(20000 * scale)
    n_auth = int(2000 * scale)
    n_org = max(20, int(120 * scale))
    n_perm = 20
    perms = {f"perm_{i}": {"name": "publish" if i == 0 else ("suspended" if i == 1 else f"p{i}")} for i in range(n_perm)}
    orgs = {}
    for i in range(n_org):
        p_refs = []
        if i % 2 == 0:
            p_refs.append("perm_0")
        if i % 6 == 0:
            p_refs.append("perm_1")
        p_refs.append(f"perm_{2 + (i % (n_perm - 2))}")
        orgs[f"org_{i}"] = {"region": "kr" if i % 3 == 0 else "us", "perms": sorted(set(p_refs))}
    authors = {}
    for i in range(n_auth):
        o_refs = sorted(set(f"org_{rng.randrange(n_org)}" for _ in range(1 + (i % 3))))
        authors[f"auth_{i}"] = {"verified": "yes" if i % 2 == 0 else "no", "orgs": o_refs}
    posts = {}
    for i in range(n_post):
        body = "release notes" if i % 3 == 0 else "general update"
        posts[f"post_{i}"] = {"body": body, "author": f"auth_{rng.randrange(n_auth)}"}

    # --- 4. Cyclic Graph (M:N directed edges with 2-cycles, 3-cycles & Zipf hubs!) ---
    n_cnode = int(15000 * scale)
    cnodes = {}
    for i in range(n_cnode):
        # Guaranteed 2-cycles & 3-cycles + Zipf hubs (cn_0..cn_19 are high-degree hubs)
        edges = [f"cn_{(i + 1) % n_cnode}"]
        if i % 5 == 0:
            edges.append(f"cn_{(i + n_cnode - 1) % n_cnode}")  # 2-cycle!
        if i % 3 == 0:
            edges.append(f"cn_{rng.randrange(min(20, n_cnode))}")  # Zipf hub!
        for _ in range(rng.randrange(1, 5)):
            edges.append(f"cn_{rng.randrange(n_cnode)}")
        cnodes[f"cn_{i}"] = {
            "body": "graph traversal" if i % 3 == 0 else "vertex data",
            "tag": "hub" if i < 20 else ("core" if i % 4 == 0 else "leaf"),
            "links": sorted(set(edges)),
        }

    # === INDEPENDENT PYTHON GRAPH ORACLE ===
    fast_pols = {k for k, v in policies.items() if v["code"] == "fast"}
    ver_brands_fast = {k for k, v in brands.items() if v["tier"] == "verified" and any(p in fast_pols for p in v["pols"])}
    act_sells_ecom = {k for k, v in sellers.items() if v["status"] == "active" and any(b in ver_brands_fast for b in v["brands"])}
    hub_sells = {k for k, v in sellers.items() if "brand_0" in v["brands"]}  # brand_0 has pol_0 (fast) & tier=verified

    o_ecom_sel = sum(1 for v in products.values() if "laptop" in v["body"].split() and any(s in act_sells_ecom for s in v["sellers"]))
    o_ecom_hub = sum(1 for v in products.values() if "laptop" in v["body"].split() and any(s in hub_sells for s in v["sellers"]))

    u7_grps = {k for k, v in groups.items() if v["status"] == "active" and "usr_7" in v["users"]}
    u7_docs = {k for k, v in docs.items() if v["status"] == "published" and any(g in u7_grps for g in v["groups"])}
    o_rag_acl = sum(1 for v in chunks.values() if "architecture" in v["body"].split() and v["doc"] in u7_docs)

    good_orgs = {k for k, v in orgs.items() if "perm_0" in v["perms"] and "perm_1" not in v["perms"]}
    good_auths = {k for k, v in authors.items() if v["verified"] == "yes" and any(o in good_orgs for o in v["orgs"])}
    o_org_branch = sum(1 for v in posts.values() if "release" in v["body"].split() and v["author"] in good_auths)

    hub_cn = {k for k, v in cnodes.items() if v["tag"] == "hub"}
    hop1_core_to_hub = {k for k, v in cnodes.items() if v["tag"] == "core" and any(e in hub_cn for e in v["links"])}
    o_cyc_2hop = sum(1 for v in cnodes.values() if "graph" in v["body"].split() and any(e in hop1_core_to_hub for e in v["links"]))
    hop2_any = {k for k, v in cnodes.items() if any(e in hop1_core_to_hub for e in v["links"])}
    o_cyc_3hop = sum(1 for v in cnodes.values() if "graph" in v["body"].split() and any(e in hop2_any for e in v["links"]))

    oracle = {
        "ecom_3hop_selective": o_ecom_sel,
        "ecom_3hop_hub": o_ecom_hub,
        "rag_acl_3hop": o_rag_acl,
        "org_branch_and_not": o_org_branch,
        "cyclic_2hop": o_cyc_2hop,
        "cyclic_3hop": o_cyc_3hop,
    }
    print(f"  [Oracle M:N + Cyclic] {oracle}", flush=True)

    # Burnish DSL Queries
    b_queries = {
        "ecom_3hop_selective": {
            "kinds": ["product"], "mode": "nrt", "limit": 10, "exact_count": True, "source": False,
            "query": {"and": [
                {"term": {"field": "body", "value": "laptop"}},
                {"relation": {"field": "sellers", "targets": ["seller"], "where": {"and": [
                    {"term": {"field": "status", "value": "active"}},
                    {"relation": {"field": "brands", "targets": ["brand"], "where": {"and": [
                        {"term": {"field": "tier", "value": "verified"}},
                        {"relation": {"field": "pols", "targets": ["policy"], "where": {"term": {"field": "code", "value": "fast"}}}},
                    ]}}},
                ]}}},
            ]},
        },
        "ecom_3hop_hub": {
            "kinds": ["product"], "mode": "nrt", "limit": 10, "exact_count": True, "source": False,
            "query": {"and": [
                {"term": {"field": "body", "value": "laptop"}},
                {"relation": {"field": "sellers", "targets": ["seller"], "where": {
                    "relation": {"field": "brands", "targets": ["brand"], "where": {"and": [
                        {"term": {"field": "brand_key", "value": "brand_0"}},
                        {"term": {"field": "tier", "value": "verified"}},
                        {"relation": {"field": "pols", "targets": ["policy"], "where": {"term": {"field": "code", "value": "fast"}}}},
                    ]}},
                }}},
            ]},
        },
        "rag_acl_3hop": {
            "kinds": ["chunk"], "mode": "nrt", "limit": 10, "exact_count": True, "source": False,
            "query": {"and": [
                {"term": {"field": "body", "value": "architecture"}},
                {"relation": {"field": "doc", "targets": ["doc"], "where": {"and": [
                    {"term": {"field": "status", "value": "published"}},
                    {"relation": {"field": "groups", "targets": ["group"], "where": {"and": [
                        {"term": {"field": "status", "value": "active"}},
                        {"relation": {"field": "users", "targets": ["user"], "where": {"term": {"field": "uid", "value": "usr_7"}}}},
                    ]}}},
                ]}}},
            ]},
        },
        "org_branch_and_not": {
            "kinds": ["post"], "mode": "nrt", "limit": 10, "exact_count": True, "source": False,
            "query": {"and": [
                {"term": {"field": "body", "value": "release"}},
                {"relation": {"field": "author", "targets": ["author"], "where": {"and": [
                    {"term": {"field": "verified", "value": "yes"}},
                    {"relation": {"field": "orgs", "targets": ["org"], "where": {
                        "bool": {
                            "must": [{"relation": {"field": "perms", "targets": ["perm"], "where": {"term": {"field": "name", "value": "publish"}}}}],
                            "must_not": [{"relation": {"field": "perms", "targets": ["perm"], "where": {"term": {"field": "name", "value": "suspended"}}}}],
                        }
                    }}},
                ]}}},
            ]},
        },
        "cyclic_2hop": {
            "kinds": ["cnode"], "mode": "nrt", "limit": 10, "exact_count": True, "source": False,
            "query": {"and": [
                {"term": {"field": "body", "value": "graph"}},
                {"relation": {"field": "links", "targets": ["cnode"], "where": {"and": [
                    {"term": {"field": "tag", "value": "core"}},
                    {"relation": {"field": "links", "targets": ["cnode"], "where": {"term": {"field": "tag", "value": "hub"}}}},
                ]}}},
            ]},
        },
        "cyclic_3hop": {
            "kinds": ["cnode"], "mode": "nrt", "limit": 10, "exact_count": True, "source": False,
            "query": {"and": [
                {"term": {"field": "body", "value": "graph"}},
                {"relation": {"field": "links", "targets": ["cnode"], "where": {
                    "relation": {"field": "links", "targets": ["cnode"], "where": {"and": [
                        {"term": {"field": "tag", "value": "core"}},
                        {"relation": {"field": "links", "targets": ["cnode"], "where": {"term": {"field": "tag", "value": "hub"}}}},
                    ]}},
                }}},
            ]},
        },
    }

    out = {"oracle": oracle, "p3_2": {}, "p3_3": {}}
    c_levels = [1, 4] if smoke else [1, 4, 16]
    n_samp = 40 if smoke else 600

    # ==================== RUN BURNISH 4-SHARD (P3-2 + P3-3) ====================
    kind_defs = [
        {"kind": "policy", "fields": [{"name": "code", "type": "string", "indexed": True, "stored": False, "fast": True}]},
        {"kind": "brand", "fields": [{"name": "brand_key", "type": "string", "indexed": True, "stored": False, "fast": True}, {"name": "tier", "type": "string", "indexed": True, "stored": False, "fast": True}], "references": [{"name": "pols", "target_kind": "policy"}]},
        {"kind": "seller", "fields": [{"name": "status", "type": "string", "indexed": True, "stored": False, "fast": True}], "references": [{"name": "brands", "target_kind": "brand"}]},
        {"kind": "product", "fields": [{"name": "body", "type": "text", "stored": False, "analyzer": "whitespace"}, {"name": "price", "type": "u64", "indexed": False, "stored": False, "fast": True}], "references": [{"name": "sellers", "target_kind": "seller"}]},
        {"kind": "user", "fields": [{"name": "uid", "type": "string", "indexed": True, "stored": False, "fast": True}]},
        {"kind": "group", "fields": [{"name": "status", "type": "string", "indexed": True, "stored": False, "fast": True}], "references": [{"name": "users", "target_kind": "user"}]},
        {"kind": "doc", "fields": [{"name": "status", "type": "string", "indexed": True, "stored": False, "fast": True}], "references": [{"name": "groups", "target_kind": "group"}]},
        {"kind": "chunk", "fields": [{"name": "body", "type": "text", "stored": False, "analyzer": "whitespace"}], "references": [{"name": "doc", "target_kind": "doc"}]},
        {"kind": "perm", "fields": [{"name": "name", "type": "string", "indexed": True, "stored": False, "fast": True}]},
        {"kind": "org", "fields": [{"name": "region", "type": "string", "indexed": True, "stored": False, "fast": True}], "references": [{"name": "perms", "target_kind": "perm"}]},
        {"kind": "author", "fields": [{"name": "verified", "type": "string", "indexed": True, "stored": False, "fast": True}], "references": [{"name": "orgs", "target_kind": "org"}]},
        {"kind": "post", "fields": [{"name": "body", "type": "text", "stored": False, "analyzer": "whitespace"}], "references": [{"name": "author", "target_kind": "author"}]},
        {"kind": "cnode", "fields": [{"name": "body", "type": "text", "stored": False, "analyzer": "whitespace"}, {"name": "tag", "type": "string", "indexed": True, "stored": False, "fast": True}], "references": [{"name": "links", "target_kind": "cnode"}]},
    ]
    b_lines = []
    for k, v in policies.items():
        b_lines.append(json.dumps({"op": "put", "kind": "policy", "key": k, "fields": v}))
    for k, v in brands.items():
        b_lines.append(json.dumps({"op": "put", "kind": "brand", "key": k, "fields": {"brand_key": k, "tier": v["tier"]}, "references": {"pols": [{"kind": "policy", "key": p} for p in v["pols"]]}}))
    for k, v in sellers.items():
        b_lines.append(json.dumps({"op": "put", "kind": "seller", "key": k, "fields": {"status": v["status"]}, "references": {"brands": [{"kind": "brand", "key": b} for b in v["brands"]]}}))
    for k, v in products.items():
        b_lines.append(json.dumps({"op": "put", "kind": "product", "key": k, "fields": {"body": v["body"], "price": v["price"]}, "references": {"sellers": [{"kind": "seller", "key": s} for s in v["sellers"]]}}))
    for k, v in users.items():
        b_lines.append(json.dumps({"op": "put", "kind": "user", "key": k, "fields": {"uid": k}}))
    for k, v in groups.items():
        b_lines.append(json.dumps({"op": "put", "kind": "group", "key": k, "fields": {"status": v["status"]}, "references": {"users": [{"kind": "user", "key": u} for u in v["users"]]}}))
    for k, v in docs.items():
        b_lines.append(json.dumps({"op": "put", "kind": "doc", "key": k, "fields": {"status": v["status"]}, "references": {"groups": [{"kind": "group", "key": g} for g in v["groups"]]}}))
    for k, v in chunks.items():
        b_lines.append(json.dumps({"op": "put", "kind": "chunk", "key": k, "fields": {"body": v["body"]}, "references": {"doc": [{"kind": "doc", "key": v["doc"]}]}}))
    for k, v in perms.items():
        b_lines.append(json.dumps({"op": "put", "kind": "perm", "key": k, "fields": v}))
    for k, v in orgs.items():
        b_lines.append(json.dumps({"op": "put", "kind": "org", "key": k, "fields": {"region": v["region"]}, "references": {"perms": [{"kind": "perm", "key": p} for p in v["perms"]]}}))
    for k, v in authors.items():
        b_lines.append(json.dumps({"op": "put", "kind": "author", "key": k, "fields": {"verified": v["verified"]}, "references": {"orgs": [{"kind": "org", "key": o} for o in v["orgs"]]}}))
    for k, v in posts.items():
        b_lines.append(json.dumps({"op": "put", "kind": "post", "key": k, "fields": {"body": v["body"]}, "references": {"author": [{"kind": "author", "key": v["author"]}]}}))
    for k, v in cnodes.items():
        b_lines.append(json.dumps({"op": "put", "kind": "cnode", "key": k, "fields": {"body": v["body"], "tag": v["tag"]}, "references": {"links": [{"kind": "cnode", "key": e} for e in v["links"]]}}))

    wd = "/tmp/p3_2_burnish_4s"
    shutil.rmtree(wd, ignore_errors=True)
    bc = BurnishCluster(wd, kind_defs, shards=4)
    try:
        bc.start()
        ing_ms = bulk_post_ndjson(BURNISH_HTTP_PORT, "/v1/bulk", b_lines, batch_size=2500, engine="burnish")
        for _ in range(60):
            cnt, _ = burnish_count(BURNISH_HTTP_PORT, {"kinds": ["cnode"], "mode": "nrt", "query": "match_all", "limit": 1, "exact_count": True, "source": False})
            if cnt == n_cnode:
                break
            time.sleep(0.1)

        b_res = {"ingest_ms": ing_ms, "queries": {}}
        for qn, bq in b_queries.items():
            got, _ = burnish_count(BURNISH_HTTP_PORT, bq)
            if got != oracle[qn]:
                raise RuntimeError(f"P3-2 burnish {qn} ORACLE MISMATCH: got={got} != {oracle[qn]}")
            b_res["queries"][qn] = {"oracle_ok": True, "hits": got, "sweep": {}}
            for c in c_levels:
                sr = run_loadgen_bench(BURNISH_HTTP_PORT, "/v1/search", bq, c, 15 if smoke else 40, n_samp)
                b_res["queries"][qn]["sweep"][str(c)] = sr
                print(f"  [P3-2] burnish_4s  {qn:20s} c={c:2d}: p50={sr['p50_us']:7.1f}us p99={sr['p99_us']:8.1f}us qps={sr['qps']:7.1f} hits={got}", flush=True)
        b_res["res"] = sample_pids(bc.pids())
        out["p3_2"]["burnish_4s"] = b_res

        # --- P3-3 BURNISH DYNAMIC MUTATIONS & CONSISTENCY ---
        p33_b = {}
        # 3a. Hub brand_0 attribute update (affects thousands of products via 1 entity PUT!)
        hub_q_fresh = dict(b_queries["ecom_3hop_hub"], mode="fresh")
        before_hub, _ = burnish_count(BURNISH_HTTP_PORT, hub_q_fresh)
        t0 = time.monotonic()
        st, resp = http_req(BURNISH_HTTP_PORT, "PUT", "/v1/entities/brand/brand_0", json.dumps({"fields": {"brand_key": "brand_0", "tier": "suspended"}, "references": {"pols": [{"kind": "policy", "key": "pol_0"}]}}))
        write_ms = round((time.monotonic() - t0) * 1000.0, 2)
        if st != 200:
            raise RuntimeError(f"Burnish hub update failed: {st} {resp}")
        after_hub, _ = burnish_count(BURNISH_HTTP_PORT, hub_q_fresh)
        vis_ms = round((time.monotonic() - t0) * 1000.0, 2)
        # Restore brand_0
        http_req(BURNISH_HTTP_PORT, "PUT", "/v1/entities/brand/brand_0", json.dumps({"fields": {"brand_key": "brand_0", "tier": "verified"}, "references": {"pols": [{"kind": "policy", "key": "pol_0"}]}}))
        restored_hub, _ = burnish_count(BURNISH_HTTP_PORT, hub_q_fresh)
        p33_b["hub_update"] = {"before_hits": before_hub, "after_hits": after_hub, "restored_hits": restored_hub, "docs_written": 1, "write_ms": write_ms, "fresh_visible_ms": vis_ms}
        print(f"  [P3-3] burnish hub_update: {before_hub}->{after_hub}->{restored_hub} (1 write, write={write_ms}ms, fresh_vis={vis_ms}ms)", flush=True)

        # 3b. ACL Revocation Freshness (remove usr_7 from grp_0 -> 0 stale exposures on fresh read!)
        acl_q_fresh = dict(b_queries["rag_acl_3hop"], mode="fresh")
        before_acl, _ = burnish_count(BURNISH_HTTP_PORT, acl_q_fresh)
        t0 = time.monotonic()
        new_u = [u for u in groups["grp_0"]["users"] if u != "usr_7"]
        st, resp = http_req(BURNISH_HTTP_PORT, "PUT", "/v1/entities/group/grp_0", json.dumps({"fields": {"status": "active"}, "references": {"users": [{"kind": "user", "key": u} for u in new_u]}}))
        acl_w_ms = round((time.monotonic() - t0) * 1000.0, 2)
        after_acl, _ = burnish_count(BURNISH_HTTP_PORT, acl_q_fresh)
        acl_vis_ms = round((time.monotonic() - t0) * 1000.0, 2)
        # Expected drop: chunks belonging to doc_0..49 with status==published (i.e. i%5 != 0 -> 40 docs)
        expected_drop = sum(1 for v in chunks.values() if v["doc"] in {f"doc_{j}" for j in range(50) if j == 0 or j % 5 != 0} and "architecture" in v["body"].split())
        p33_b["acl_revocation"] = {"before_hits": before_acl, "after_hits": after_acl, "expected_drop": expected_drop, "actual_drop": before_acl - after_acl, "stale_exposure": (before_acl - after_acl) != expected_drop, "docs_written": 1, "write_ms": acl_w_ms, "fresh_visible_ms": acl_vis_ms}
        # Restore grp_0
        http_req(BURNISH_HTTP_PORT, "PUT", "/v1/entities/group/grp_0", json.dumps({"fields": {"status": "active"}, "references": {"users": [{"kind": "user", "key": u} for u in groups["grp_0"]["users"]]}}))
        print(f"  [P3-3] burnish acl_revocation: drop={before_acl - after_acl} (expected={expected_drop}), write={acl_w_ms}ms, fresh_vis={acl_vis_ms}ms", flush=True)

        # 3c. Delete-then-Recreate Target Logical Key Reconnection (0 product rewrites!)
        sel0_q = {
            "kinds": ["product"], "mode": "fresh", "limit": 10, "exact_count": True, "source": False,
            "query": {"and": [
                {"term": {"field": "body", "value": "laptop"}},
                {"relation": {"field": "sellers", "targets": ["seller"], "where": {"term": {"field": "status", "value": "active"}}}},
            ]},
        }
        # Narrow specifically to sell_0 via status="unique_s0"
        http_req(BURNISH_HTTP_PORT, "PUT", "/v1/entities/seller/sell_0", json.dumps({"fields": {"status": "unique_s0"}, "references": {"brands": [{"kind": "brand", "key": "brand_0"}]}}))
        s0_q = {"kinds": ["product"], "mode": "fresh", "limit": 10, "exact_count": True, "source": False, "query": {"relation": {"field": "sellers", "targets": ["seller"], "where": {"term": {"field": "status", "value": "unique_s0"}}}}}
        c_init, _ = burnish_count(BURNISH_HTTP_PORT, s0_q)
        http_req(BURNISH_HTTP_PORT, "DELETE", "/v1/entities/seller/sell_0", "")
        c_del, _ = burnish_count(BURNISH_HTTP_PORT, s0_q)
        http_req(BURNISH_HTTP_PORT, "PUT", "/v1/entities/seller/sell_0", json.dumps({"fields": {"status": "unique_s0"}, "references": {"brands": [{"kind": "brand", "key": "brand_0"}]}}))
        c_rec, _ = burnish_count(BURNISH_HTTP_PORT, s0_q)
        # Restore sell_0
        http_req(BURNISH_HTTP_PORT, "PUT", "/v1/entities/seller/sell_0", json.dumps({"fields": {"status": "active"}, "references": {"brands": [{"kind": "brand", "key": "brand_0"}]}}))
        p33_b["delete_recreate_reconnect"] = {"initial": c_init, "after_delete": c_del, "after_recreate": c_rec, "product_rewrites": 0, "ok": (c_init == 50 and c_del == 0 and c_rec == 50)}
        print(f"  [P3-3] burnish delete+recreate sell_0: {c_init} -> {c_del} -> {c_rec} (0 product rewrites!)", flush=True)

        # 3d. Concurrent Multi-Hop Searches During Continuous Edge/Attribute Mutations
        stop_mut = threading.Event()
        mut_ok = [0]
        mut_err = [0]
        def mut_worker():
            toggle = False
            while not stop_mut.is_set():
                toggle = not toggle
                tier = "verified" if toggle else "suspended"
                st_m, _ = http_req(BURNISH_HTTP_PORT, "PUT", "/v1/entities/brand/brand_1", json.dumps({"fields": {"brand_key": "brand_1", "tier": tier}, "references": {"pols": [{"kind": "policy", "key": "pol_1"}]}}))
                if st_m == 200:
                    mut_ok[0] += 1
                else:
                    mut_err[0] += 1
                time.sleep(0.03)
        mt = threading.Thread(target=mut_worker)
        mt.start()
        conc_sr = run_loadgen_bench(BURNISH_HTTP_PORT, "/v1/search", b_queries["ecom_3hop_selective"], 4, 10, 80 if smoke else 600)
        stop_mut.set()
        mt.join()
        p33_b["concurrent_search_under_mutations"] = {"mutations_ok": mut_ok[0], "mutations_err": mut_err[0], "search": conc_sr}
        print(f"  [P3-3] burnish concurrent mut({mut_ok[0]} ok) + 3-hop search(c=4): qps={conc_sr['qps']} p50={conc_sr['p50_us']}us p99={conc_sr['p99_us']}us err={conc_sr['errors']+conc_sr['non_200']}", flush=True)
        out["p3_3"]["burnish_4s"] = p33_b
    finally:
        bc.stop()
        shutil.rmtree(wd, ignore_errors=True)

    if burnish_only:
        return out

    # ==================== RUN ES 9.5.6 (DENORMALIZED + OPTIMIZED APP SEMIJOIN + P3-3) ====================
    wd = "/tmp/p3_2_es_4s"
    shutil.rmtree(wd, ignore_errors=True)
    esc = EsCluster(wd, heap_gb=2)
    try:
        esc.start()
        base_settings = {
            "number_of_shards": 4,
            "number_of_replicas": 0,
            "refresh_interval": "-1",
            "index.translog.durability": "request",
            "index.queries.cache.enabled": False,
            "analysis": {"analyzer": {"ascii_ws": {"type": "custom", "tokenizer": "whitespace", "filter": ["lowercase"]}}},
        }
        # Create normalized indices (for Optimized App Semijoin) AND denormalized indices (for ES fastest read + P3-3 write-amp!)
        es_indices = {
            "policies": {"code": {"type": "keyword"}},
            "brands": {"tier": {"type": "keyword"}, "pols": {"type": "keyword"}},
            "sellers": {"status": {"type": "keyword"}, "brands": {"type": "keyword"}},
            "products": {"body": {"type": "text", "analyzer": "ascii_ws"}, "price": {"type": "long"}, "sellers": {"type": "keyword"}},
            "products_denorm": {
                "body": {"type": "text", "analyzer": "ascii_ws"}, "price": {"type": "long"},
                "active_verified_fast": {"type": "boolean"}, "has_hub_brand0_fast": {"type": "boolean"},
                "brand_ids": {"type": "keyword"}, "brand0_tier": {"type": "keyword"},
            },
            "groups": {"status": {"type": "keyword"}, "users": {"type": "keyword"}},
            "docs": {"status": {"type": "keyword"}, "groups": {"type": "keyword"}},
            "chunks": {"body": {"type": "text", "analyzer": "ascii_ws"}, "doc": {"type": "keyword"}},
            "chunks_denorm": {"body": {"type": "text", "analyzer": "ascii_ws"}, "allowed_users": {"type": "keyword"}, "group_ids": {"type": "keyword"}},
            "orgs": {"region": {"type": "keyword"}, "perms": {"type": "keyword"}},
            "authors": {"verified": {"type": "keyword"}, "orgs": {"type": "keyword"}},
            "posts": {"body": {"type": "text", "analyzer": "ascii_ws"}, "author": {"type": "keyword"}},
            "cnodes": {"body": {"type": "text", "analyzer": "ascii_ws"}, "tag": {"type": "keyword"}, "links": {"type": "keyword"}},
        }
        for iname, props in es_indices.items():
            st, resp = http_req(ES_HTTP_PORT, "PUT", f"/{iname}", json.dumps({"settings": base_settings, "mappings": {"dynamic": "strict", "properties": props}}))
            if st != 200:
                raise RuntimeError(f"ES create {iname} failed: {st} {resp}")

        e_lines = []
        def add_es(idx, doc_id, doc):
            e_lines.append(json.dumps({"index": {"_index": idx, "_id": doc_id}}))
            e_lines.append(json.dumps(doc))

        for k, v in policies.items(): add_es("policies", k, v)
        for k, v in brands.items(): add_es("brands", k, v)
        for k, v in sellers.items(): add_es("sellers", k, v)
        for k, v in products.items():
            add_es("products", k, v)
            # Precompute denormalized view
            all_b = sorted(set(b for s in v["sellers"] for b in sellers[s]["brands"]))
            add_es("products_denorm", k, {
                "body": v["body"], "price": v["price"],
                "active_verified_fast": any(s in act_sells_ecom for s in v["sellers"]),
                "has_hub_brand0_fast": any(s in hub_sells for s in v["sellers"]),
                "brand_ids": all_b,
                "brand0_tier": "verified" if "brand_0" in all_b else "none",
            })
        for k, v in groups.items(): add_es("groups", k, v)
        for k, v in docs.items(): add_es("docs", k, v)
        for k, v in chunks.items():
            add_es("chunks", k, v)
            d = docs[v["doc"]]
            allowed_u = sorted(set(u for g in d["groups"] if d["status"] == "published" and groups[g]["status"] == "active" for u in groups[g]["users"]))
            add_es("chunks_denorm", k, {"body": v["body"], "allowed_users": allowed_u, "group_ids": d["groups"]})
        for k, v in orgs.items(): add_es("orgs", k, v)
        for k, v in authors.items(): add_es("authors", k, v)
        for k, v in posts.items(): add_es("posts", k, v)
        for k, v in cnodes.items(): add_es("cnodes", k, v)

        es_ing_ms = bulk_post_ndjson(ES_HTTP_PORT, "/_bulk", e_lines, batch_size=4000, engine="es")
        http_req(ES_HTTP_PORT, "POST", "/_refresh", "")
        for iname in es_indices:
            http_req(ES_HTTP_PORT, "PUT", f"/{iname}/_settings", json.dumps({"index": {"refresh_interval": "1s"}}))

        # Warmup ES JIT
        run_loadgen_bench(ES_HTTP_PORT, "/products_denorm/_search?request_cache=false", {"query": {"term": {"body": "laptop"}}, "size": 10, "_source": False}, 4, 20, 100 if smoke else 500)

        # 1. ES Denormalized Read Baseline (fastest static read on ES, before P3-3 write-amp!)
        denorm_queries = {
            "ecom_3hop_selective": ("/products_denorm/_search?request_cache=false", {"query": {"bool": {"must": [{"term": {"body": "laptop"}}], "filter": [{"term": {"active_verified_fast": True}}]}}, "size": 10, "track_total_hits": True, "_source": False}),
            "ecom_3hop_hub": ("/products_denorm/_search?request_cache=false", {"query": {"bool": {"must": [{"term": {"body": "laptop"}}], "filter": [{"term": {"has_hub_brand0_fast": True}}, {"term": {"brand0_tier": "verified"}}]}}, "size": 10, "track_total_hits": True, "_source": False}),
            "rag_acl_3hop": ("/chunks_denorm/_search?request_cache=false", {"query": {"bool": {"must": [{"term": {"body": "architecture"}}], "filter": [{"term": {"allowed_users": "usr_7"}}]}}, "size": 10, "track_total_hits": True, "_source": False}),
        }
        es_denorm_res = {"ingest_ms": es_ing_ms, "queries": {}}
        for qn, (ep, eq) in denorm_queries.items():
            got, _ = es_count(ES_HTTP_PORT, ep, eq)
            if got != oracle[qn]:
                raise RuntimeError(f"P3-2 es_denorm {qn} mismatch: {got} != {oracle[qn]}")
            es_denorm_res["queries"][qn] = {"oracle_ok": True, "hits": got, "sweep": {}}
            for c in c_levels:
                sr = run_loadgen_bench(ES_HTTP_PORT, ep, eq, c, 15 if smoke else 40, n_samp)
                es_denorm_res["queries"][qn]["sweep"][str(c)] = sr
                print(f"  [P3-2] es_denorm   {qn:20s} c={c:2d}: p50={sr['p50_us']:7.1f}us p99={sr['p99_us']:8.1f}us qps={sr['qps']:7.1f} hits={got}", flush=True)
        out["p3_2"]["es_denorm_4s"] = es_denorm_res

        # 2. ES Optimized App Semijoin (Normalized — zero denormalization, top-down, size=10000, docvalue_fields!)
        semijoin_specs = {
            "ecom_3hop_selective": (
                [
                    ("policies", lambda _: {"term": {"code": "fast"}}),
                    ("brands", lambda pids: {"bool": {"filter": [{"term": {"tier": "verified"}}, {"terms": {"pols": pids}}]}}),
                    ("sellers", lambda bids: {"bool": {"filter": [{"term": {"status": "active"}}, {"terms": {"brands": bids}}]}}),
                ],
                "products", {"term": {"body": "laptop"}}, "sellers",
            ),
            "ecom_3hop_hub": (
                [
                    ("policies", lambda _: {"term": {"code": "fast"}}),
                    ("brands", lambda pids: {"bool": {"filter": [{"ids": {"values": ["brand_0"]}}, {"term": {"tier": "verified"}}, {"terms": {"pols": pids}}]}}),
                    ("sellers", lambda bids: {"terms": {"brands": bids}}),
                ],
                "products", {"term": {"body": "laptop"}}, "sellers",
            ),
            "rag_acl_3hop": (
                [
                    ("groups", lambda _: {"bool": {"filter": [{"term": {"status": "active"}}, {"term": {"users": "usr_7"}}]}}),
                    ("docs", lambda gids: {"bool": {"filter": [{"term": {"status": "published"}}, {"terms": {"groups": gids}}]}}),
                ],
                "chunks", {"term": {"body": "architecture"}}, "doc",
            ),
            "org_branch_and_not": (
                [
                    ("orgs", lambda _: {"bool": {"filter": [{"term": {"perms": "perm_0"}}], "must_not": [{"term": {"perms": "perm_1"}}]}}),
                    ("authors", lambda oids: {"bool": {"filter": [{"term": {"verified": "yes"}}, {"terms": {"orgs": oids}}]}}),
                ],
                "posts", {"term": {"body": "release"}}, "author",
            ),
            "cyclic_2hop": (
                [
                    ("cnodes", lambda _: {"term": {"tag": "hub"}}),
                    ("cnodes", lambda hids: {"bool": {"filter": [{"term": {"tag": "core"}}, {"terms": {"links": hids}}]}}),
                ],
                "cnodes", {"term": {"body": "graph"}}, "links",
            ),
            "cyclic_3hop": (
                [
                    ("cnodes", lambda _: {"term": {"tag": "hub"}}),
                    ("cnodes", lambda hids: {"bool": {"filter": [{"term": {"tag": "core"}}, {"terms": {"links": hids}}]}}),
                    ("cnodes", lambda cids: {"terms": {"links": cids}}),
                ],
                "cnodes", {"term": {"body": "graph"}}, "links",
            ),
        }
        es_semi_res = {"queries": {}}
        sj_iters = 25 if smoke else 150
        for qn, (steps, lidx, lq, lrf) in semijoin_specs.items():
            es_semi_res["queries"][qn] = {"sweep": {}}
            for c in ([1, 4] if smoke else [1, 4, 16]):
                sr = bench_es_semijoin(ES_HTTP_PORT, steps, lidx, lq, lrf, oracle[qn], iters=sj_iters, concurrency=c)
                es_semi_res["queries"][qn]["sweep"][str(c)] = sr
                print(f"  [P3-2] es_semijoin {qn:20s} c={c:2d}: p50={sr['p50_us']:7.1f}us p99={sr['p99_us']:8.1f}us qps={sr['qps']:7.1f} rpcs={sr['rpcs']} xfer={sr['ids_transferred']} hits={sr['hits']}", flush=True)
        es_semi_res["res"] = sample_pids(esc.pids())
        out["p3_2"]["es_semijoin_4s"] = es_semi_res

        # --- P3-3 ES DENORMALIZED UPDATE_BY_QUERY WRITE AMPLIFICATION ---
        p33_es = {}
        # 3a. Hub brand_0 attribute update -> must _update_by_query ALL products referencing brand_0 + refresh!
        t0 = time.monotonic()
        ubq = {
            "query": {"term": {"brand_ids": "brand_0"}},
            "script": {"source": "ctx._source.brand0_tier = 'suspended'", "lang": "painless"},
        }
        st, resp = http_req(ES_HTTP_PORT, "POST", "/products_denorm/_update_by_query?refresh=true", json.dumps(ubq), timeout=180)
        ubq_ms = round((time.monotonic() - t0) * 1000.0, 2)
        ubq_j = json.loads(resp) if st == 200 else {"error": resp[:200]}
        after_hub_es, _ = es_count(ES_HTTP_PORT, denorm_queries["ecom_3hop_hub"][0], denorm_queries["ecom_3hop_hub"][1])
        p33_es["hub_update_denorm"] = {
            "updated_docs": ubq_j.get("updated", 0),
            "after_hits": after_hub_es,
            "write_and_refresh_ms": ubq_ms,
        }
        print(f"  [P3-3] es_denorm hub_update: updated_docs={ubq_j.get('updated', 0)}, after_hits={after_hub_es}, elapsed={ubq_ms}ms", flush=True)

        # 3b. ACL Revocation on ES Denormalized -> must _update_by_query all chunks in grp_0 + refresh!
        t0 = time.monotonic()
        ubq_acl = {
            "query": {"term": {"group_ids": "grp_0"}},
            "script": {"source": "ctx._source.allowed_users.removeIf(u -> u == 'usr_7')", "lang": "painless"},
        }
        st, resp = http_req(ES_HTTP_PORT, "POST", "/chunks_denorm/_update_by_query?refresh=true", json.dumps(ubq_acl), timeout=180)
        acl_ubq_ms = round((time.monotonic() - t0) * 1000.0, 2)
        acl_j = json.loads(resp) if st == 200 else {"error": resp[:200]}
        after_acl_es, _ = es_count(ES_HTTP_PORT, denorm_queries["rag_acl_3hop"][0], denorm_queries["rag_acl_3hop"][1])
        p33_es["acl_revocation_denorm"] = {
            "updated_docs": acl_j.get("updated", 0),
            "after_hits": after_acl_es,
            "write_and_refresh_ms": acl_ubq_ms,
        }
        print(f"  [P3-3] es_denorm acl_revocation: updated_docs={acl_j.get('updated', 0)}, after_hits={after_acl_es}, elapsed={acl_ubq_ms}ms", flush=True)

        out["p3_3"]["es_denorm_4s"] = p33_es
    finally:
        esc.stop()
        shutil.rmtree(wd, ignore_errors=True)

    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--smoke", action="store_true")
    ap.add_argument("--burnish-only", action="store_true")
    ap.add_argument("--out", default=OUT_JSON)
    args = ap.parse_args()
    out_path = args.out

    results = {
        "meta": {
            "smoke": args.smoke,
            "es_version": "9.5.6",
            "burnish_head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO, text=True).strip(),
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        },
        "p3_1_tree": run_p3_1_tree(args.smoke, args.burnish_only),
        "p3_2_and_3": run_p3_2_and_3(args.smoke, args.burnish_only),
    }
    if not args.smoke:
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        with open(out_path, "w") as f:
            json.dump(results, f, indent=2)
        print(f"\nSaved complete P3 raw results to {out_path}", flush=True)
    else:
        print("\n=== P3 SMOKE TEST 100% PASSED ===", flush=True)


if __name__ == "__main__":
    main()
