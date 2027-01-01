#!/usr/bin/env python3
"""
P2 Fair Benchmark Orchestrator: Burnish HEAD (burnish + burnish-http) vs Elasticsearch 9.5.6.
Plain HTTP/1.1 keep-alive on 127.0.0.1 using shared compiled Rust loadgen (/tmp/p2_http_loadgen).
Covers P2-1 (common env), P2-2 (fair ES tuning), P2-3 (4 ingest scenarios x 10 boundaries),
and P2-4 (21 verified query families, ES local vs dfs global BM25, concurrency sweep c=1..32, open-loop).
"""
import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import bench_common as bc

REPO = bc.REPO_ROOT
BURNISH_BIN = os.path.join(REPO, "zig-out/bin/burnish")
BURNISH_HTTP_BIN = os.path.join(REPO, "zig-out/bin/burnish-http")
ES_HOME = os.environ.get("BURNISH_ES_HOME", os.path.join(REPO, ".work/comparison/elasticsearch-9.5.6"))
ES_BIN = os.path.join(ES_HOME, "bin/elasticsearch")
LOADGEN_BIN = os.environ.get("BURNISH_LOADGEN_BIN", "/tmp/p2_http_loadgen")

ARTICLES_BIN = os.environ.get("BURNISH_ARTICLES_BIN", "/tmp/p1_core_articles/articles.bin")
ORACLE_PATH = os.environ.get("BURNISH_ORACLE_PATH", "/tmp/p1_core_articles/oracle.json")
OUT_JSON = bc.default_out("p2_http_results.json")

BURNISH_HTTP_PORT = 18080
ES_HTTP_PORT = 19200
ES_TRANSPORT_PORT = 19300

dir_bytes = bc.dir_bytes
http_req = bc.http_req
sample_pids = bc.sample_pids


def wait_quiescent(pids, max_wait_s=30.0):
    t0 = time.monotonic()
    calm = 0
    while time.monotonic() - t0 < max_wait_s:
        s = sample_pids(pids)
        if s["pct_cpu"] < 5.0:
            calm += 1
            if calm >= 2:
                break
        else:
            calm = 0
        time.sleep(0.5)
    return round((time.monotonic() - t0) * 1000.0, 1)


class BurnishCluster:
    def __init__(self, work_dir, shards=4):
        self.work_dir = work_dir
        self.shards = shards
        self.secret = secrets.token_hex(24)
        self.server_proc = None
        self.gw_proc = None
        self.native_port = None
        self.data_dir = os.path.join(work_dir, "data")

    def start(self):
        t0 = time.monotonic()
        os.makedirs(self.work_dir, exist_ok=True)
        sources = []
        for s in range(self.shards):
            first = (1 << 64) * s // self.shards
            last = (1 << 64) * (s + 1) // self.shards - 1
            sources.append({
                "scope": s + 1,
                "node": 19,
                "kind": "article",
                "range": {"first": first, "last": last},
                "fields": [
                    {"name": "doc_id", "type": "u64", "indexed": False, "stored": True, "fast": True},
                    {"name": "title", "type": "text", "stored": True, "analyzer": "whitespace"},
                    {"name": "body", "type": "text", "stored": True, "analyzer": "whitespace"},
                    {"name": "text_bytes", "type": "i64", "indexed": False, "stored": False, "fast": True, "filter_index": True},
                    {"name": "updated_at", "type": "i64", "indexed": False, "stored": False, "fast": True, "filter_index": True},
                ],
                "references": [],
            })
        MiB = 1024 * 1024
        token_hash = list(hashlib.sha256(self.secret.encode()).digest())
        srv_cfg = {
            "directory": self.data_dir,
            "journal": {
                "identity": {"domain": [7] * 16, "node": 19},
                "wal_disk_bytes": 1024 * MiB,
                "artifact_disk_bytes": 6 * 1024 * MiB,
            },
            "sources": sources,
            "credentials": [{"client": "p2bench", "token_sha256": token_hash}],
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
        srv_cfg_path = os.path.join(self.work_dir, "burnish.json")
        # JSON dump preserves exact 64-bit unsigned ints in Python!
        with open(srv_cfg_path, "w") as f:
            json.dump(srv_cfg, f)

        srv_log = open(os.path.join(self.work_dir, "burnish.stderr"), "w")
        self.server_proc = subprocess.Popen(
            [BURNISH_BIN, "serve", srv_cfg_path],
            stdout=subprocess.PIPE,
            stderr=srv_log,
            text=True,
        )
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            line = self.server_proc.stdout.readline()
            if not line:
                if self.server_proc.poll() is not None:
                    raise RuntimeError(f"burnish exited early: {open(os.path.join(self.work_dir, 'burnish.stderr')).read()}")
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
        gw_cfg_path = os.path.join(self.work_dir, "burnish_http.json")
        with open(gw_cfg_path, "w") as f:
            json.dump(gw_cfg, f)
        gw_log = open(os.path.join(self.work_dir, "burnish_http.log"), "w")
        self.gw_proc = subprocess.Popen(
            [BURNISH_HTTP_BIN, gw_cfg_path],
            stdout=gw_log,
            stderr=subprocess.STDOUT,
        )
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            st, _ = http_req(BURNISH_HTTP_PORT, "GET", "/readyz", timeout=2)
            if st == 200:
                break
            if self.gw_proc.poll() is not None:
                raise RuntimeError(f"burnish-http exited: {open(os.path.join(self.work_dir, 'burnish_http.log')).read()}")
            time.sleep(0.05)
        else:
            raise RuntimeError("burnish-http ready timeout")
        return round((time.monotonic() - t0) * 1000.0, 1)

    def pids(self):
        return [p.pid for p in (self.server_proc, self.gw_proc) if p and p.poll() is None]

    def stop(self):
        t0 = time.monotonic()
        if self.gw_proc and self.gw_proc.poll() is None:
            self.gw_proc.terminate()
            try:
                self.gw_proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.gw_proc.kill()
                self.gw_proc.wait()
        if self.server_proc and self.server_proc.poll() is None:
            self.server_proc.terminate()
            try:
                self.server_proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                self.server_proc.kill()
                self.server_proc.wait()
        return round((time.monotonic() - t0) * 1000.0, 1)


class EsCluster:
    def __init__(self, work_dir, heap_gb=2):
        self.work_dir = work_dir
        self.heap_gb = heap_gb
        self.proc = None
        self.jvm_pid = None
        self.data_dir = os.path.join(work_dir, "data")
        self.conf_dir = os.path.join(work_dir, "config")
        self.logs_dir = os.path.join(work_dir, "logs")

    def start(self):
        t0 = time.monotonic()
        os.makedirs(self.data_dir, exist_ok=True)
        os.makedirs(self.logs_dir, exist_ok=True)
        shutil.copytree(os.path.join(ES_HOME, "config"), self.conf_dir, dirs_exist_ok=True)
        os.makedirs(os.path.join(self.conf_dir, "jvm.options.d"), exist_ok=True)
        # Fair tuned JVM options (NO AlwaysPreTouch artificial RSS bloat!)
        with open(os.path.join(self.conf_dir, "jvm.options.d", "p2.options"), "w") as f:
            f.write(f"-Xms{self.heap_gb}g\n-Xmx{self.heap_gb}g\n")
        yml = f"""cluster.name: p2-fair-bench
node.name: p2-node-1
discovery.type: single-node
network.host: 127.0.0.1
http.port: {ES_HTTP_PORT}
transport.port: {ES_TRANSPORT_PORT}
path.data: {self.data_dir}
path.logs: {self.logs_dir}
xpack.security.enabled: false
xpack.ml.enabled: false
ingest.geoip.downloader.enabled: false
cluster.routing.allocation.disk.threshold_enabled: false
indices.memory.index_buffer_size: 25%
"""
        with open(os.path.join(self.conf_dir, "elasticsearch.yml"), "w") as f:
            f.write(yml)

        env = os.environ.copy()
        env["ES_PATH_CONF"] = self.conf_dir
        env["ES_TMPDIR"] = os.path.join(self.work_dir, "tmp")
        os.makedirs(env["ES_TMPDIR"], exist_ok=True)
        logf = open(os.path.join(self.work_dir, "es.log"), "w")
        self.proc = subprocess.Popen([ES_BIN], env=env, stdout=logf, stderr=subprocess.STDOUT)

        deadline = time.monotonic() + 60.0
        while time.monotonic() < deadline:
            st, body = http_req(ES_HTTP_PORT, "GET", "/_cluster/health", timeout=2)
            if st == 200:
                break
            if self.proc.poll() is not None:
                raise RuntimeError(f"ES exited early:\n{open(os.path.join(self.work_dir, 'es.log')).read()[-2000:]}")
            time.sleep(0.2)
        else:
            raise RuntimeError("ES startup timeout")
        # Resolve actual JVM PID (bin/elasticsearch is a shell launcher!)
        st_n, nb = http_req(ES_HTTP_PORT, "GET", "/_nodes/_local/process", timeout=5)
        if st_n == 200:
            nj = json.loads(nb)
            for node_info in nj.get("nodes", {}).values():
                self.jvm_pid = node_info.get("process", {}).get("id")
                break
        return round((time.monotonic() - t0) * 1000.0, 1)

    def create_index(self, shards=4, refresh_interval="-1", durability="request"):
        t0 = time.monotonic()
        body = {
            "settings": {
                "number_of_shards": shards,
                "number_of_replicas": 0,
                "refresh_interval": refresh_interval,
                "index.translog.durability": durability,
                "index.queries.cache.enabled": False,
                "analysis": {
                    "analyzer": {
                        "ascii_ws": {
                            "type": "custom",
                            "tokenizer": "whitespace",
                            "filter": ["lowercase"],
                        }
                    }
                },
            },
            "mappings": {
                "dynamic": "strict",
                "properties": {
                    "doc_id": {"type": "long"},
                    "title": {"type": "text", "analyzer": "ascii_ws"},
                    "body": {"type": "text", "analyzer": "ascii_ws"},
                    "text_bytes": {"type": "long"},
                    "updated_at": {"type": "long"},
                },
            },
        }
        st, resp = http_req(ES_HTTP_PORT, "PUT", "/articles", json.dumps(body))
        if st != 200:
            raise RuntimeError(f"ES create_index failed: {st} {resp}")
        return round((time.monotonic() - t0) * 1000.0, 1)

    def pids(self):
        if self.jvm_pid:
            return [self.jvm_pid]
        return [self.proc.pid] if self.proc and self.proc.poll() is None else []

    def stop(self):
        t0 = time.monotonic()
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        return round((time.monotonic() - t0) * 1000.0, 1)


def build_query_pairs():
    """Returns list of (name, burnish_body, es_body, expected_oracle_key, is_bm25)."""
    def b_wrap(q, limit=10, exact=True, source=False, sort=None, flt=None):
        o = {"kinds": ["article"], "mode": "nrt", "query": q, "limit": limit, "exact_count": exact, "source": source}
        if flt is not None:
            o["filter"] = flt
        if sort is not None:
            o["sort"] = sort
        return o

    def e_wrap(q, size=10, track=True, source=False, sort=None):
        o = {"query": q, "size": size, "track_total_hits": track, "_source": source}
        if sort is not None:
            o["sort"] = sort
        return o

    b_term = lambda v: {"term": {"field": "body", "value": v}}
    e_term = lambda v: {"term": {"body": v}}

    return [
        ("term_low_quantum", b_wrap(b_term("quantum")), e_wrap(e_term("quantum")), "term:quantum", True),
        ("term_med_science", b_wrap(b_term("science")), e_wrap(e_term("science")), "term:science", True),
        ("term_high_history_exact", b_wrap(b_term("history"), 10, True), e_wrap(e_term("history"), 10, True), "term:history", True),
        ("term_high_history_wand", b_wrap(b_term("history"), 10, False), e_wrap(e_term("history"), 10, False), "wand:history", True),
        ("term_high_history_top100", b_wrap(b_term("history"), 100, False), e_wrap(e_term("history"), 100, False), "wand100:history", True),
        ("term_high_history_top1000", b_wrap(b_term("history"), 1000, False), e_wrap(e_term("history"), 1000, False), "wand1000:history", True),
        (
            "and_united_states",
            b_wrap({"and": [b_term("united"), b_term("states")]}),
            e_wrap({"bool": {"must": [e_term("united"), e_term("states")]}}),
            "and_united_states",
            True,
        ),
        (
            "and_world_war_century",
            b_wrap({"and": [b_term("world"), b_term("war"), b_term("century")]}),
            e_wrap({"bool": {"must": [e_term("world"), e_term("war"), e_term("century")]}}),
            "and_world_war_century",
            True,
        ),
        (
            "and_us_mil_hist",
            b_wrap({"and": [b_term("united"), b_term("states"), b_term("military"), b_term("history")]}),
            e_wrap({"bool": {"must": [e_term("united"), e_term("states"), e_term("military"), e_term("history")]}}),
            "and_us_mil_hist",
            True,
        ),
        (
            "or_4term_exact",
            b_wrap({"or": [b_term("science"), b_term("history"), b_term("philosophy"), b_term("economy")]}, 10, True),
            e_wrap({"bool": {"should": [e_term("science"), e_term("history"), e_term("philosophy"), e_term("economy")], "minimum_should_match": 1}}, 10, True),
            "or_sci_hist_phil_econ",
            True,
        ),
        (
            "or_4term_wand",
            b_wrap({"or": [b_term("science"), b_term("history"), b_term("philosophy"), b_term("economy")]}, 10, False),
            e_wrap({"bool": {"should": [e_term("science"), e_term("history"), e_term("philosophy"), e_term("economy")], "minimum_should_match": 1}}, 10, False),
            "wand:or_4term",
            True,
        ),
        (
            "and_not_us_football",
            b_wrap({"bool": {"must": [b_term("united"), b_term("states")], "must_not": [b_term("football")]}}),
            e_wrap({"bool": {"must": [e_term("united"), e_term("states")], "must_not": [e_term("football")]}}),
            "and_not_us_football",
            True,
        ),
        (
            "phrase0_united_states",
            b_wrap({"match_phrase": {"field": "body", "text": "united states", "slop": 0}}),
            e_wrap({"match_phrase": {"body": {"query": "united states", "slop": 0}}}),
            "phrase0_united_states",
            True,
        ),
        (
            "phrase2_united_states",
            b_wrap({"match_phrase": {"field": "body", "text": "united states", "slop": 2}}),
            e_wrap({"match_phrase": {"body": {"query": "united states", "slop": 2}}}),
            "phrase2_united_states",
            True,
        ),
        (
            "prefix_scien",
            b_wrap({"prefix": {"field": "body", "text": "scien", "limit": 10000}}),
            e_wrap({"prefix": {"body": {"value": "scien"}}}),
            "prefix_scien",
            False,
        ),
        (
            "fuzzy1_histry",
            b_wrap({"fuzzy": {"field": "body", "text": "histry", "max_edits": 1, "transpositions": False, "limit": 1024}}),
            e_wrap({"fuzzy": {"body": {"value": "histry", "fuzziness": 1, "transpositions": False, "max_expansions": 1024}}}),
            "fuzzy1_histry",
            False,
        ),
        (
            "range_and_term",
            b_wrap(b_term("history"), flt={"range": {"field": "text_bytes", "gte": 20000}}),
            e_wrap({"bool": {"must": [e_term("history")], "filter": [{"range": {"text_bytes": {"gte": 20000}}}]}}),
            "history_and_tb_ge_20000",
            True,
        ),
        (
            "sort_tb_desc",
            b_wrap(
                b_term("history"),
                10,
                True,
                False,
                sort=[{"by": {"field": "text_bytes"}, "order": "desc"}, {"by": {"field": "doc_id"}, "order": "asc"}],
            ),
            e_wrap(e_term("history"), 10, True, False, sort=[{"text_bytes": "desc"}, {"doc_id": "asc"}]),
            "sort_tb_desc",
            False,
        ),
        (
            "fetch_top10_source",
            b_wrap(b_term("history"), 10, True, True),
            e_wrap(e_term("history"), 10, True, True),
            "term:history",
            True,
        ),
        (
            "empty_result",
            b_wrap(b_term("zzxxyyqqnonexistenttoken999")),
            e_wrap(e_term("zzxxyyqqnonexistenttoken999")),
            "empty",
            False,
        ),
        (
            "constant_score_filter_only",
            b_wrap("match_all", 10, True, False, flt={"range": {"field": "text_bytes", "gte": 20000}}),
            e_wrap({"constant_score": {"filter": {"range": {"text_bytes": {"gte": 20000}}}}}, 10, True, False),
            "range_tb_ge_20000",
            False,
        ),
    ]


def parse_response_summary(engine, body_str):
    try:
        j = json.loads(body_str)
    except Exception:
        return {"parse_error": body_str[:200]}
    if engine == "es":
        hits_obj = j.get("hits", {})
        tot = hits_obj.get("total", {})
        total_val = tot.get("value") if isinstance(tot, dict) else tot
        arr = hits_obj.get("hits", [])
        top_ids = [int(h["_id"]) for h in arr[:10] if str(h.get("_id", "")).isdigit()]
        scores = [h.get("_score") for h in arr if h.get("_score") is not None]
        src_bytes = sum(len(json.dumps(h.get("_source", ""))) for h in arr if "_source" in h)
        return {
            "total": total_val,
            "hits_len": len(arr),
            "top_ids": top_ids,
            "top1_score": scores[0] if scores else None,
            "last_score": scores[-1] if scores else None,
            "source_bytes": src_bytes,
            "shards_failed": j.get("_shards", {}).get("failed", 0),
        }
    else:
        arr = j.get("hits") or j.get("items") or []
        total_val = j.get("count")
        if total_val is None:
            total_val = j.get("total_hits")
        if total_val is None:
            total_val = j.get("total")
        top_ids = []
        scores = []
        src_bytes = 0
        for h in arr[:10]:
            k = h.get("key")
            if k is not None and str(k).isdigit():
                top_ids.append(int(k))
            if h.get("score") is not None:
                scores.append(h["score"])
            if "_source" in h and h["_source"]:
                src_bytes += len(json.dumps(h["_source"]))
            elif "source" in h and h["source"]:
                src_bytes += len(json.dumps(h["source"]))
            elif "fields" in h and h["fields"]:
                src_bytes += len(json.dumps(h["fields"]))
        return {
            "total": total_val,
            "hits_len": len(arr),
            "top_ids": top_ids,
            "top1_score": scores[0] if scores else None,
            "last_score": scores[-1] if scores else None,
            "source_bytes": src_bytes,
        }


def run_loadgen_bench(port, path, body_obj, concurrency, warmup, samples, rate=0.0, duration_s=0.0):
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
        json.dump(body_obj, tf)
        bf = tf.name
    try:
        cmd = [
            LOADGEN_BIN, "bench",
            "--port", str(port),
            "--path", path,
            "--body-file", bf,
            "--concurrency", str(concurrency),
            "--warmup", str(warmup),
            "--samples", str(samples),
        ]
        if rate > 0 and duration_s > 0:
            cmd += ["--rate", str(rate), "--duration-s", str(duration_s)]
        out = subprocess.check_output(cmd, text=True)
        return json.loads(out.strip().splitlines()[-1])
    finally:
        os.unlink(bf)


def run_loadgen_bulk(engine, port, docs, batch_bytes, concurrency, overlap_qps=0.0):
    probe_path = "/articles/_search?request_cache=false" if engine == "es" else "/v1/search"
    probe_body = (
        {"query": {"term": {"body": "history"}}, "size": 10, "track_total_hits": False, "_source": False}
        if engine == "es"
        else {"kinds": ["article"], "mode": "nrt", "query": {"term": {"field": "body", "value": "history"}}, "limit": 10, "exact_count": False, "source": False}
    )
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
        json.dump(probe_body, tf)
        pf = tf.name
    try:
        cmd = [
            LOADGEN_BIN, "bulk",
            "--engine", engine,
            "--port", str(port),
            "--articles-bin", ARTICLES_BIN,
            "--docs", str(docs),
            "--batch-bytes", str(batch_bytes),
            "--concurrency", str(concurrency),
            "--index", "articles" if engine == "es" else "article",
            "--overlap-qps", str(overlap_qps),
            "--probe-path", probe_path,
            "--probe-body-file", pf,
        ]
        out = subprocess.check_output(cmd, text=True)
        return json.loads(out.strip().splitlines()[-1])
    finally:
        os.unlink(pf)


def verify_oracle_count(engine, port, docs, oracle, is_smoke):
    t0 = time.monotonic()
    if engine == "es":
        st1, b1 = http_req(port, "POST", "/articles/_search?request_cache=false", json.dumps({"query": {"match_all": {}}, "size": 0, "track_total_hits": True}))
        st2, b2 = http_req(port, "POST", "/articles/_search?request_cache=false", json.dumps({"query": {"term": {"body": "history"}}, "size": 10, "track_total_hits": True, "_source": False}))
    else:
        st1, b1 = http_req(port, "POST", "/v1/search", json.dumps({"kinds": ["article"], "mode": "fresh", "query": "match_all", "limit": 1, "exact_count": True, "source": False}))
        st2, b2 = http_req(port, "POST", "/v1/search", json.dumps({"kinds": ["article"], "mode": "fresh", "query": {"term": {"field": "body", "value": "history"}}, "limit": 10, "exact_count": True, "source": False}))
    s1 = parse_response_summary(engine, b1)
    s2 = parse_response_summary(engine, b2)
    errs = []
    if st1 != 200 or s1.get("total") != docs:
        errs.append(f"all_docs={s1.get('total')} != {docs} (st={st1})")
    if not is_smoke and (st2 != 200 or s2.get("total") != oracle["counts"]["term"]["history"]):
        errs.append(f"history={s2.get('total')} != {oracle['counts']['term']['history']}")
    return round((time.monotonic() - t0) * 1000.0, 1), s1.get("total"), s2.get("total"), errs


def run_ingest_scenario(label, engine, shards, docs, batch_bytes, concurrency, refresh_interval, overlap_qps, oracle, is_smoke, run_search_suite=False, search_samples=400, sweep_samples=2000):
    work_dir = os.path.join("/tmp", f"p2_{label}_{engine}")
    shutil.rmtree(work_dir, ignore_errors=True)
    os.makedirs(work_dir, exist_ok=True)
    rec = {
        "label": label,
        "engine": engine,
        "shards": shards,
        "docs": docs,
        "batch_bytes": batch_bytes,
        "concurrency": concurrency,
        "refresh_interval": refresh_interval,
        "overlap_qps": overlap_qps,
    }
    cluster = BurnishCluster(work_dir, shards=shards) if engine == "burnish" else EsCluster(work_dir, heap_gb=2)
    port = BURNISH_HTTP_PORT if engine == "burnish" else ES_HTTP_PORT
    try:
        t_e2e = time.monotonic()
        rec["boot_ms"] = cluster.start()
        rec["schema_ms"] = 0.0 if engine == "burnish" else cluster.create_index(shards=shards, refresh_interval=refresh_interval)
        rec["res_before_ingest"] = sample_pids(cluster.pids())

        bulk_res = run_loadgen_bulk(engine, port, docs, batch_bytes, concurrency, overlap_qps=overlap_qps)
        rec["bulk"] = bulk_res
        if bulk_res["errors"] > 0:
            print(f"  [WARN] {label}/{engine} bulk errors={bulk_res['errors']} first={bulk_res['first_error']}", flush=True)

        # Make all documents searchable
        t_vis = time.monotonic()
        if engine == "es":
            st, _ = http_req(port, "POST", "/articles/_refresh", "")
            if st != 200:
                raise RuntimeError(f"ES _refresh failed: {st}")
            # Restore 1s refresh after batch load if it was -1
            if refresh_interval == "-1":
                http_req(port, "PUT", "/articles/_settings", json.dumps({"index": {"refresh_interval": "1s"}}))
        else:
            # Wait for NRT snapshot to catch up to durable count (with fresh probe)
            for _ in range(120):
                st, b = http_req(port, "POST", "/v1/search", json.dumps({"kinds": ["article"], "mode": "nrt", "query": "match_all", "limit": 1, "exact_count": True, "source": False}))
                if st == 200 and parse_response_summary("burnish", b).get("total") == docs:
                    break
                time.sleep(0.1)
        rec["all_searchable_delta_ms"] = round((time.monotonic() - t_vis) * 1000.0, 1)
        rec["all_searchable_total_ms"] = round(bulk_res["durable_ms"] + rec["all_searchable_delta_ms"], 1)

        oms, got_all, got_hist, oerrs = verify_oracle_count(engine, port, docs, oracle, is_smoke)
        rec["oracle_verify_ms"] = oms
        rec["oracle_all_docs"] = got_all
        rec["oracle_history_docs"] = got_hist
        rec["oracle_errors"] = oerrs
        rec["res_after_ingest"] = sample_pids(cluster.pids())

        rec["quiescent_wait_ms"] = wait_quiescent(cluster.pids(), max_wait_s=20.0 if not is_smoke else 3.0)
        rec["res_quiescent"] = sample_pids(cluster.pids())
        rec["disk_mib_before_stop"] = round(dir_bytes(cluster.data_dir) / (1024 * 1024), 2)

        if run_search_suite:
            rec["search"] = run_p2_4_search_suite(engine, port, shards, oracle, is_smoke, search_samples, sweep_samples, cluster.pids())

        rec["shutdown_ms"] = cluster.stop()
        rec["total_e2e_ms"] = round((time.monotonic() - t_e2e) * 1000.0, 1)
        rec["disk_mib_after_stop"] = round(dir_bytes(cluster.data_dir) / (1024 * 1024), 2)
        return rec
    finally:
        cluster.stop()
        shutil.rmtree(work_dir, ignore_errors=True)


def run_p2_4_search_suite(engine, port, shards, oracle, is_smoke, search_samples, sweep_samples, pids):
    pairs = build_query_pairs()
    # Global JIT/Page-cache warmup on ES & Burnish (10s in full mode, 1s in smoke)
    print(f"  [P2-4] Warming up {engine} ({shards} shards)...", flush=True)
    warm_q = pairs[2][1] if engine == "burnish" else pairs[2][2]
    warm_path = "/v1/search" if engine == "burnish" else "/articles/_search?request_cache=false"
    run_loadgen_bench(port, warm_path, warm_q, concurrency=4, warmup=20, samples=200 if is_smoke else 1500)

    suite = {"families": {}, "es_dfs_families": {}, "concurrency_sweep": {}, "open_loop": {}}

    # 1. All 21 query families at concurrency=1 (clean low-load p50/p95/p99 + oracle check)
    for name, b_q, e_q, okey, is_bm25 in pairs:
        q_body = b_q if engine == "burnish" else e_q
        q_path = "/v1/search" if engine == "burnish" else "/articles/_search?request_cache=false"
        n_samp = 30 if is_smoke else search_samples
        # Slow phrase/fuzzy queries use slightly fewer samples at c=1 so total runtime stays crisp
        if not is_smoke and name.startswith("fuzzy"):
            n_samp = 40
        elif not is_smoke and name.startswith("phrase"):
            n_samp = 150
        w_n = 5 if (not is_smoke and name.startswith("fuzzy")) else (10 if is_smoke else 30)
        res = run_loadgen_bench(port, q_path, q_body, concurrency=1, warmup=w_n, samples=n_samp)
        res.pop("sample_response", None)
        # Fetch untruncated full response for exact oracle verification (incl. top100/top1000/source!)
        _, full_resp = http_req(port, "POST", q_path, json.dumps(q_body))
        summary = parse_response_summary(engine, full_resp)
        q_errs = validate_query_oracle(name, summary, okey, is_bm25, oracle, is_smoke)
        res["summary"] = summary
        res["oracle_errors"] = q_errs
        suite["families"][name] = res
        print(f"    {engine:7s} {name:28s}: p50={res['p50_us']:8.1f}us p99={res['p99_us']:8.1f}us hits={summary.get('total')} errs={len(q_errs)}", flush=True)

        # For ES on multi-shard, also measure dfs_query_then_fetch (Global BM25 parity!) on BM25 queries
        if engine == "es" and shards > 1 and is_bm25 and name in (
            "term_low_quantum", "term_med_science", "term_high_history_exact", "term_high_history_wand",
            "and_world_war_century", "or_4term_exact", "phrase0_united_states", "range_and_term", "fetch_top10_source"
        ):
            dfs_path = "/articles/_search?request_cache=false&search_type=dfs_query_then_fetch"
            dres = run_loadgen_bench(port, dfs_path, e_q, concurrency=1, warmup=10 if is_smoke else 20, samples=n_samp)
            dres.pop("sample_response", None)
            _, full_dfs = http_req(port, "POST", dfs_path, json.dumps(e_q))
            ds = parse_response_summary("es", full_dfs)
            dres["summary"] = ds
            suite["es_dfs_families"][name] = dres

    # 2. Concurrency sweep (c = 1, 4, 8, 16, 32) with N >= 2,000 samples (full mode) on 5 representative queries!
    sweep_queries = [
        "term_med_science",
        "term_high_history_wand",
        "and_world_war_century",
        "phrase0_united_states",
        "sort_tb_desc",
    ]
    c_levels = [1, 4] if is_smoke else [1, 4, 8, 16, 32]
    pair_map = {p[0]: (p[1], p[2]) for p in pairs}
    for qn in sweep_queries:
        suite["concurrency_sweep"][qn] = {}
        q_body = pair_map[qn][0] if engine == "burnish" else pair_map[qn][1]
        q_path = "/v1/search" if engine == "burnish" else "/articles/_search?request_cache=false"
        for c in c_levels:
            ns = 40 if is_smoke else (600 if qn.startswith("phrase") else sweep_samples)
            sres = run_loadgen_bench(port, q_path, q_body, concurrency=c, warmup=10 if is_smoke else 100, samples=ns)
            sres.pop("sample_response", None)
            sres["server_res"] = sample_pids(pids)
            suite["concurrency_sweep"][qn][str(c)] = sres
            print(f"    [SWEEP] {engine:7s} {qn:24s} c={c:2d}: qps={sres['qps']:8.1f} p50={sres['p50_us']:8.1f}us p99={sres['p99_us']:8.1f}us err={sres['errors']+sres['non_200']}", flush=True)

    # 3. Open-loop paced arrival (eliminates Coordinated Omission!) on term_med_science at fixed QPS
    ol_rates = [100] if is_smoke else [500, 1500, 3000]
    ol_dur = 2.0 if is_smoke else 6.0
    q_body = pair_map["term_med_science"][0] if engine == "burnish" else pair_map["term_med_science"][1]
    q_path = "/v1/search" if engine == "burnish" else "/articles/_search?request_cache=false"
    for r_qps in ol_rates:
        ores = run_loadgen_bench(port, q_path, q_body, concurrency=16, warmup=50, samples=0, rate=r_qps, duration_s=ol_dur)
        ores.pop("sample_response", None)
        suite["open_loop"][f"term_med_science_{r_qps}qps"] = ores
        print(f"    [OPEN]  {engine:7s} term_med_science @{r_qps:4d}qps: actual={ores['qps']:7.1f} p50={ores['p50_us']:7.1f}us p99={ores['p99_us']:7.1f}us q_p99={ores['queue_p99_us']:7.1f}us", flush=True)

    suite["res_after_search"] = sample_pids(pids)
    return suite


def validate_query_oracle(name, summary, okey, is_bm25, oracle, is_smoke):
    errs = []
    if "parse_error" in summary:
        return [f"parse_error: {summary['parse_error']}"]
    if summary.get("shards_failed", 0) != 0:
        errs.append(f"shards_failed={summary['shards_failed']}")

    if is_smoke:
        if name == "empty_result" and summary.get("total", 0) != 0:
            errs.append(f"empty_result={summary.get('total')} != 0")
        if name == "fetch_top10_source" and summary.get("source_bytes", 0) <= 0:
            errs.append("fetch_top10_source returned 0 source bytes")
        if is_bm25 and summary.get("hits_len", 0) > 1:
            s1, sl = summary.get("top1_score"), summary.get("last_score")
            if s1 is None or s1 <= 0 or (s1 == 1.0 and sl == 1.0):
                errs.append(f"suspect constant_score on BM25 query: top1={s1} last={sl}")
        return errs

    counts = oracle["counts"]
    if okey == "empty":
        if summary.get("total") != 0:
            errs.append(f"total={summary.get('total')} != 0")
    elif okey.startswith("term:"):
        exp = counts["term"][okey.split(":")[1]]
        if summary.get("total") != exp:
            errs.append(f"total={summary.get('total')} != oracle {exp}")
    elif okey.startswith("wand"):
        if summary.get("hits_len", 0) < 10:
            errs.append(f"hits_len={summary.get('hits_len')} < 10")
    elif okey == "sort_tb_desc":
        exp_ids = [r["doc_id"] for r in oracle["history_sort_tb_desc_top10"]]
        if summary.get("top_ids") != exp_ids:
            errs.append(f"top_ids={summary.get('top_ids')} != oracle {exp_ids}")
        if summary.get("total") != counts["term"]["history"]:
            errs.append(f"total={summary.get('total')} != {counts['term']['history']}")
    elif okey == "phrase2_united_states":
        if summary.get("total") != 57350:
            errs.append(f"total={summary.get('total')} != 57350")
    elif okey == "fuzzy1_histry":
        if summary.get("total") != 36925:
            errs.append(f"total={summary.get('total')} != 36925")
    elif okey in counts:
        if summary.get("total") != counts[okey]:
            errs.append(f"total={summary.get('total')} != oracle {counts[okey]}")

    if name == "fetch_top10_source" and summary.get("source_bytes", 0) <= 0:
        errs.append("fetch_top10_source returned 0 source bytes")
    if is_bm25 and summary.get("hits_len", 0) > 1:
        s1, sl = summary.get("top1_score"), summary.get("last_score")
        if s1 is None or s1 <= 0 or (s1 == 1.0 and sl == 1.0):
            errs.append(f"suspect constant_score on BM25 query: top1={s1} last={sl}")
    return errs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--smoke", action="store_true", help="Fast 2000-doc E2E smoke test")
    ap.add_argument("--burnish-only", action="store_true", help="Run only Burnish scenarios (reuse ES baseline)")
    ap.add_argument("--out", default=OUT_JSON, help="Output JSON path")
    args = ap.parse_args()
    out_path = args.out

    with open(ORACLE_PATH) as f:
        oracle = json.load(f)

    docs = 2000 if args.smoke else oracle["docs"]
    results = {
        "meta": {
            "smoke": args.smoke,
            "docs": docs,
            "es_version": "9.5.6",
            "burnish_head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO, text=True).strip(),
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        },
        "runs": [],
    }

    # Scenarios (interleaved Burnish / ES order)
    if args.smoke:
        scenarios = [
            ("batch_4s", "burnish", 4, 2 * 1024 * 1024, 4, "-1", 0.0, True),
            ("batch_4s", "es",      4, 2 * 1024 * 1024, 4, "-1", 0.0, True),
        ]
    else:
        scenarios = [
            # Track 1: Batch Bulk Ingest + Full P2-4 Search Suite (4 shards, 8 MiB batches)
            ("batch_4s", "burnish", 4, 8 * 1024 * 1024, 4, "-1", 0.0, True),
            ("batch_4s", "es",      4, 8 * 1024 * 1024, 4, "-1", 0.0, True),
            # Track 2: NRT Continuous Ingest (4 shards, 1s refresh target, matched 8 MiB batches)
            ("nrt_4s",   "es",      4, 8 * 1024 * 1024, 4, "1s", 0.0, False),
            ("nrt_4s",   "burnish", 4, 8 * 1024 * 1024, 4, "1s", 0.0, False),
            # Track 3: Mixed Read + Write (4 shards, 50 QPS live BM25 searches during ingest!)
            ("mixed_4s", "burnish", 4, 8 * 1024 * 1024, 4, "1s", 50.0, False),
            ("mixed_4s", "es",      4, 8 * 1024 * 1024, 4, "1s", 50.0, False),
            # Track 4: Single-Shard Parity (1 shard, 8 MiB batches + 1-shard search check)
            ("batch_1s", "es",      1, 8 * 1024 * 1024, 4, "-1", 0.0, True),
            ("batch_1s", "burnish", 1, 8 * 1024 * 1024, 4, "-1", 0.0, True),
        ]

    if args.burnish_only:
        scenarios = [s for s in scenarios if s[1] == "burnish"]

    for label, eng, shards, bbytes, conc, ri, oqps, do_search in scenarios:
        print(f"\n=== [P2] {label} | engine={eng} shards={shards} docs={docs} batch={bbytes//(1024*1024)}MiB overlap_qps={oqps} ===", flush=True)
        rec = run_ingest_scenario(
            label, eng, shards, docs, bbytes, conc, ri, oqps, oracle, args.smoke,
            run_search_suite=do_search,
            search_samples=300 if label == "batch_1s" else 400,
            sweep_samples=1000 if label == "batch_1s" else 2000,
        )
        results["runs"].append(rec)
        print(
            f"  DONE {label}/{eng}: boot={rec['boot_ms']}ms durable={rec['bulk']['durable_ms']}ms "
            f"all_vis={rec['all_searchable_total_ms']}ms stop={rec['shutdown_ms']}ms "
            f"rss={rec['res_after_ingest']['rss_mib']}MiB cpu={rec['res_after_ingest']['cpu_s']}s "
            f"disk={rec['disk_mib_after_stop']}MiB oracle_errs={len(rec['oracle_errors'])}",
            flush=True,
        )
        if not args.smoke:
            os.makedirs(os.path.dirname(out_path), exist_ok=True)
            with open(out_path, "w") as f:
                json.dump(results, f, indent=2)

    if args.smoke:
        print("\n=== SMOKE TEST COMPLETE ===")
    else:
        print(f"\nSaved complete P2 raw results to {out_path}")


if __name__ == "__main__":
    main()
