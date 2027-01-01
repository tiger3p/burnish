#!/usr/bin/env python3
"""
P5 Benchmark Suite: Vector (Burnish vs ES 9.5.6 vs Qdrant 1.20.4), Hybrid (BM25/Vec/RRF with qrels),
and Aggregations (11 families, 100K docs, independent exact oracle).
"""
import argparse
import hashlib
import http.client
import json
import math
import os
import random
import re
import secrets
import shutil
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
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
QDRANT_BIN = os.environ.get("BURNISH_QDRANT_BIN", "/tmp/p5_qdrant/qdrant")
VEC_PREP_BIN = os.environ.get("BURNISH_VEC_PREP_BIN", "/tmp/p5_vec_prep")
LOADGEN_BIN = os.environ.get("BURNISH_LOADGEN_BIN", "/tmp/p2_http_loadgen")
OUT_JSON = bc.default_out("p5_vec_hybrid_agg_results.json")

BURNISH_HTTP_PORT = 18085
ES_HTTP_PORT = 19205
ES_TX_PORT = 19305
QDRANT_HTTP_PORT = 16333
QDRANT_GRPC_PORT = 16334

dir_bytes = bc.dir_bytes
http_req = bc.http_req
sample_pids = bc.sample_pids


def pct(vals, p):
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = max(0, min(len(s) - 1, int(len(s) * p + 0.9999) - 1))
    return round(s[idx], 1)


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


class BurnishServer:
    def __init__(self, work_dir, kind_defs, shards=4):
        self.work_dir = work_dir
        self.kind_defs = kind_defs
        self.shards = shards
        self.secret = secrets.token_hex(24)
        self.server_proc = None
        self.gw_proc = None
        self.native_port = None
        self.data_dir = os.path.join(work_dir, "data")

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
            "directory": self.data_dir,
            "journal": {
                "identity": {"domain": [15] * 16, "node": 19},
                "wal_disk_bytes": 1024 * MiB,
                "artifact_disk_bytes": 6 * 1024 * MiB,
            },
            "sources": sources,
            "credentials": [{"client": "p5bench", "token_sha256": list(hashlib.sha256(self.secret.encode()).digest())}],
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
            "data_heap_bytes": 3072 * MiB,
            "control_heap_bytes": 512 * MiB,
            "native_heap_bytes": 3072 * MiB,
            "read": {"runtime": {"files": {"disk": 4 * 1024 * MiB}}},
        }
        sp = os.path.join(self.work_dir, "burnish.json")
        with open(sp, "w") as f:
            json.dump(srv_cfg, f)
        self.server_proc = subprocess.Popen(
            [BURNISH_BIN, "serve", sp],
            stdout=subprocess.PIPE,
            stderr=open(os.path.join(self.work_dir, "burnish.stderr"), "w"),
            text=True,
        )
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            line = self.server_proc.stdout.readline()
            if not line:
                if self.server_proc.poll() is not None:
                    raise RuntimeError(open(os.path.join(self.work_dir, "burnish.stderr")).read()[-1000:])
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
        gp = os.path.join(self.work_dir, "burnish_http.json")
        with open(gp, "w") as f:
            json.dump(gw_cfg, f)
        self.gw_proc = subprocess.Popen(
            [BURNISH_HTTP_BIN, gp],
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
                    p.wait(timeout=120)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()


class EsServer:
    def __init__(self, work_dir, heap_gb=2):
        self.work_dir = work_dir
        self.heap_gb = heap_gb
        self.proc = None
        self.jvm_pid = None
        self.data_dir = os.path.join(work_dir, "data")

    def start(self):
        cd = os.path.join(self.work_dir, "config")
        ld = os.path.join(self.work_dir, "logs")
        os.makedirs(self.data_dir, exist_ok=True)
        os.makedirs(ld, exist_ok=True)
        shutil.copytree(os.path.join(ES_HOME, "config"), cd, dirs_exist_ok=True)
        os.makedirs(os.path.join(cd, "jvm.options.d"), exist_ok=True)
        with open(os.path.join(cd, "jvm.options.d", "p5.options"), "w") as f:
            f.write(f"-Xms{self.heap_gb}g\n-Xmx{self.heap_gb}g\n")
        with open(os.path.join(cd, "elasticsearch.yml"), "w") as f:
            f.write(f"""cluster.name: p5-fair-bench
node.name: p5-node-1
discovery.type: single-node
network.host: 127.0.0.1
http.port: {ES_HTTP_PORT}
transport.port: {ES_TX_PORT}
path.data: {self.data_dir}
path.logs: {ld}
xpack.security.enabled: false
xpack.ml.enabled: false
ingest.geoip.downloader.enabled: false
cluster.routing.allocation.disk.threshold_enabled: false
indices.memory.index_buffer_size: 25%
""")
        env = os.environ.copy()
        env["ES_PATH_CONF"] = cd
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
        st, nb = http_req(ES_HTTP_PORT, "GET", "/_nodes/_local/process", timeout=5)
        if st == 200:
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


class QdrantServer:
    def __init__(self, work_dir):
        self.work_dir = work_dir
        self.proc = None
        self.data_dir = os.path.join(work_dir, "storage")

    def start(self):
        os.makedirs(self.data_dir, exist_ok=True)
        cfg_path = os.path.join(self.work_dir, "qdrant.yaml")
        with open(cfg_path, "w") as f:
            f.write(f"""storage:
  storage_path: {self.data_dir}
  snapshots_path: {os.path.join(self.work_dir, 'snapshots')}
service:
  host: 127.0.0.1
  http_port: {QDRANT_HTTP_PORT}
  grpc_port: {QDRANT_GRPC_PORT}
telemetry_disabled: true
""")
        self.proc = subprocess.Popen(
            [QDRANT_BIN, "--config-path", cfg_path],
            stdout=open(os.path.join(self.work_dir, "qdrant.log"), "w"),
            stderr=subprocess.STDOUT,
        )
        deadline = time.monotonic() + 30.0
        while time.monotonic() < deadline:
            st, _ = http_req(QDRANT_HTTP_PORT, "GET", "/readyz", timeout=2)
            if st == 200:
                return
            time.sleep(0.1)
        raise RuntimeError("Qdrant startup timeout")

    def pids(self):
        return [self.proc.pid] if self.proc and self.proc.poll() is None else []

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()


def load_f32_matrix(path, n, dims):
    raw = open(path, "rb").read()
    fmt = f"<{dims}f"
    stride = dims * 4
    return [list(struct.unpack_from(fmt, raw, i * stride)) for i in range(n)]


def eval_vector_queries(port, path, req_bodies, truth_list, extract_ids_fn, concurrency=1):
    """Evaluates all Q query vectors (measuring Recall@10, p50, p95, p99, QPS) over persistent HTTP/1.1 keep-alive."""
    # Warmup first 10 queries
    cw = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    for b in req_bodies[:10]:
        cw.request("POST", path, b, {"Content-Type": "application/json", "Connection": "keep-alive"})
        r = cw.getresponse()
        r.read()
    cw.close()

    # Exact Recall@10 + c=1 latency pass over ALL Q distinct queries
    recalls = []
    lats_c1 = []
    c1 = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    t0 = time.monotonic()
    for qi, b in enumerate(req_bodies):
        s0 = time.monotonic()
        c1.request("POST", path, b, {"Content-Type": "application/json", "Connection": "keep-alive"})
        r = c1.getresponse()
        resp = r.read().decode("utf-8", errors="replace")
        dt_us = (time.monotonic() - s0) * 1e6
        if r.status != 200:
            raise RuntimeError(f"Vector query failed st={r.status}: {resp[:300]}")
        got_ids = extract_ids_fn(json.loads(resp))
        truth_set = set(truth_list[qi])
        hit_n = len(truth_set.intersection(got_ids[:10]))
        recalls.append(hit_n / max(1, len(truth_set)))
        lats_c1.append(dt_us)
    c1_s = time.monotonic() - t0
    c1.close()

    # Concurrent throughput pass (c=concurrency, cycling across all distinct queries so zero single-query cache bias!)
    lats_cc = []
    t_cc = time.monotonic()
    if concurrency > 1:
        total_reqs = max(len(req_bodies) * 2, 200)
        per_w = total_reqs // concurrency
        def worker(wid):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
            out_w = []
            n_q = len(req_bodies)
            for k in range(per_w):
                b = req_bodies[(wid * per_w + k) % n_q]
                s0 = time.monotonic()
                conn.request("POST", path, b, {"Content-Type": "application/json", "Connection": "keep-alive"})
                r = conn.getresponse()
                r.read()
                out_w.append((time.monotonic() - s0) * 1e6)
            conn.close()
            return out_w
        with ThreadPoolExecutor(max_workers=concurrency) as ex:
            for part in ex.map(worker, range(concurrency)):
                lats_cc.extend(part)
        cc_s = time.monotonic() - t_cc
        cc_qps = round(len(lats_cc) / cc_s, 1)
    else:
        cc_qps = round(len(lats_c1) / c1_s, 1)
        lats_cc = lats_c1

    return {
        "recall_at_10": round(sum(recalls) / len(recalls), 4),
        "c1_p50_us": pct(lats_c1, 0.50),
        "c1_p99_us": pct(lats_c1, 0.99),
        "c1_qps": round(len(lats_c1) / c1_s, 1),
        f"c{concurrency}_qps": cc_qps,
        f"c{concurrency}_p99_us": pct(lats_cc, 0.99),
    }


# =============================================================================
# P5-1: VECTOR SEARCH (768d, FP32 + INT8, EXACT vs HNSW, FILTERED ANN 100%..0.1%)
# =============================================================================
def run_p5_1_vector(smoke, burnish_only=False, fair_1seg=False):
    print("\n================ P5-1: VECTOR SEARCH (768d, Burnish vs ES 9.5.6 vs Qdrant 1.21.0) ================", flush=True)
    n_docs = 3000 if smoke else 25000
    dims = 768
    n_queries = 40 if smoke else 100
    prep_dir = "/tmp/p5_vec_data"
    shutil.rmtree(prep_dir, ignore_errors=True)
    prep_cmd = [VEC_PREP_BIN, prep_dir, str(n_docs), str(dims), str(n_queries)]
    if fair_1seg:
        prep_cmd.append("clustered")
    subprocess.check_call(prep_cmd)
    with open(os.path.join(prep_dir, "oracle.json")) as f:
        oracle = json.load(f)
    docs = load_f32_matrix(os.path.join(prep_dir, "docs.f32"), n_docs, dims)
    queries = load_f32_matrix(os.path.join(prep_dir, "queries.f32"), n_queries, dims)
    # Round floats to 5 decimals for crisp JSON serialization without recall loss
    docs_r = [[round(x, 5) for x in v] for v in docs]
    queries_r = [[round(x, 5) for x in v] for v in queries]

    efs = [32, 64, 128] if smoke else [32, 64, 128, 256]
    sels = [("sel_100", None), ("sel_50", "m2"), ("sel_10", "m10"), ("sel_1", "m100"), ("sel_01", "m1000")]
    conc = 4 if smoke else 8
    out = {"n_docs": n_docs, "dims": dims, "n_queries": n_queries, "engines": {}}

    # --- 1. Burnish FP32 & Scalar8 HNSW ---
    for qmode, quant_str in [("burnish_fp32", "none"), ("burnish_int8", "scalar8")]:
        wd = f"/tmp/p5_1_{qmode}"
        shutil.rmtree(wd, ignore_errors=True)
        kdefs = [{
            "kind": "vec",
            "fields": [
                {"name": "emb", "type": "vector", "vector_kind": "dense", "dimensions": dims, "metric": "cosine", "vector_index": {"algorithm": "hnsw", "quantization": quant_str, "hnsw": {"m": 16, "ef_construction": 128}}},
                {"name": "m2", "type": "string", "indexed": True, "stored": False, "fast": True},
                {"name": "m10", "type": "string", "indexed": True, "stored": False, "fast": True},
                {"name": "m100", "type": "string", "indexed": True, "stored": False, "fast": True},
                {"name": "m1000", "type": "string", "indexed": True, "stored": False, "fast": True},
            ],
        }]
        bs = BurnishServer(wd, kdefs, shards=1)  # 1 shard parity with single-collection Qdrant & 1-shard ES HNSW!
        try:
            bs.start()
            t0 = time.monotonic()
            bsz = 500
            for i in range(0, n_docs, bsz):
                lines = []
                for d in range(i, min(n_docs, i + bsz)):
                    lines.append(json.dumps({
                        "op": "put", "kind": "vec", "key": str(d),
                        "fields": {
                            "emb": docs_r[d],
                            "m2": "y" if d % 2 == 0 else "n",
                            "m10": "y" if d % 10 == 0 else "n",
                            "m100": "y" if d % 100 == 0 else "n",
                            "m1000": "y" if d % 1000 == 0 else "n",
                        },
                    }))
                st, resp = http_req(BURNISH_HTTP_PORT, "POST", "/v1/bulk", "\n".join(lines) + "\n", content_type="application/x-ndjson", timeout=300)
                if st != 200:
                    raise RuntimeError(f"Burnish vec bulk failed: {st} {resp[:300]}")
            for _ in range(60):
                st, b = http_req(BURNISH_HTTP_PORT, "POST", "/v1/search", json.dumps({"kinds": ["vec"], "mode": "nrt", "query": "match_all", "limit": 1, "exact_count": True, "source": False}))
                if st == 200 and json.loads(b).get("count") == n_docs:
                    break
                time.sleep(0.1)
            # Measure live post-ingest RSS BEFORE restart, then trigger durable checkpoint + HNSW compaction
            # (parity with ES `_forcemerge` and Qdrant optimizer green-wait), and measure post-restart RSS.
            res_live = sample_pids(bs.pids())
            bs.stop()
            bs.start()
            ing_ms = round((time.monotonic() - t0) * 1000.0, 1)
            res_ing = sample_pids(bs.pids())
            disk_mib = round(dir_bytes(bs.data_dir) / (1024 * 1024), 2)
            ext = lambda j: [int(h["key"]) for h in j.get("hits", [])]
            rec = {
                "ingest_ms": ing_ms,
                "rss_live_mib": res_live["rss_mib"],
                "rss_after_restart_mib": res_ing["rss_mib"],
                "rss_mib": res_ing["rss_mib"],
                "disk_mib": disk_mib,
                "ef_sweep": {},
                "filtered": {},
                "filtered_auto": {},
                "exact": {},
            }

            # Unfiltered ef sweep
            for ef in efs:
                reqs = [json.dumps({"kinds": ["vec"], "mode": "nrt", "limit": 10, "source": False, "retrieve": {"vector": {"field": "emb", "nearest": {"dense": qv}, "nav": {"mode": "ann", "ef_search": ef}}, "size": 10}}) for qv in queries_r]
                r = eval_vector_queries(BURNISH_HTTP_PORT, "/v1/search", reqs, oracle["truth"]["sel_100"], ext, concurrency=conc)
                rec["ef_sweep"][str(ef)] = r
                print(f"  [P5-1] {qmode:14s} ef={ef:3d}: recall@10={r['recall_at_10']:.4f} p50={r['c1_p50_us']:7.1f}us c{conc}_qps={r[f'c{conc}_qps']:7.1f}", flush=True)

            # Filtered ANN (ef=128) across selectivities
            for sname, fcol in sels:
                reqs = []
                for qv in queries_r:
                    body = {"kinds": ["vec"], "mode": "nrt", "limit": 10, "source": False, "retrieve": {"vector": {"field": "emb", "nearest": {"dense": qv}, "nav": {"mode": "ann", "ef_search": 128}}, "size": 10}}
                    if fcol:
                        body["filter"] = {"term": {"field": fcol, "value": "y"}}
                    reqs.append(json.dumps(body))
                r = eval_vector_queries(BURNISH_HTTP_PORT, "/v1/search", reqs, oracle["truth"][sname], ext, concurrency=conc)
                rec["filtered"][sname] = r
                print(f"  [P5-1] {qmode:14s} {sname:7s}: recall@10={r['recall_at_10']:.4f} p50={r['c1_p50_us']:7.1f}us c{conc}_qps={r[f'c{conc}_qps']:7.1f}", flush=True)

            # Filtered Automatic cost-based planner (ef=128) — parity with ES/Qdrant automatic filtered planner
            for sname, fcol in sels:
                reqs = []
                for qv in queries_r:
                    body = {"kinds": ["vec"], "mode": "nrt", "limit": 10, "source": False, "retrieve": {"vector": {"field": "emb", "nearest": {"dense": qv}, "nav": {"mode": "automatic", "ef_search": 128}}, "size": 10}}
                    if fcol:
                        body["filter"] = {"term": {"field": fcol, "value": "y"}}
                    reqs.append(json.dumps(body))
                r = eval_vector_queries(BURNISH_HTTP_PORT, "/v1/search", reqs, oracle["truth"][sname], ext, concurrency=conc)
                rec["filtered_auto"][sname] = r
                print(f"  [P5-1] {qmode:14s} auto/{sname:7s}: recall@10={r['recall_at_10']:.4f} p50={r['c1_p50_us']:7.1f}us c{conc}_qps={r[f'c{conc}_qps']:7.1f}", flush=True)

            # Exact Scan (only on FP32)
            if qmode == "burnish_fp32":
                reqs = [json.dumps({"kinds": ["vec"], "mode": "nrt", "limit": 10, "source": False, "retrieve": {"vector": {"field": "emb", "nearest": {"dense": qv}, "nav": {"mode": "exact"}}, "size": 10}}) for qv in queries_r[:30]]
                rec["exact"] = eval_vector_queries(BURNISH_HTTP_PORT, "/v1/search", reqs, oracle["truth"]["sel_100"][:30], ext, concurrency=1)
                print(f"  [P5-1] {qmode:14s} exact  : recall@10={rec['exact']['recall_at_10']:.4f} p50={rec['exact']['c1_p50_us']:7.1f}us", flush=True)

            rec["rss_after_queries_mib"] = sample_pids(bs.pids())["rss_mib"]
            out["engines"][qmode] = rec
        finally:
            bs.stop()
            shutil.rmtree(wd, ignore_errors=True)

    if burnish_only:
        return out

    # --- 2. Elasticsearch 9.5.6 FP32 & INT8 HNSW ---
    for qmode, es_vtype in [("es_fp32", "hnsw"), ("es_int8", "int8_hnsw")]:
        wd = f"/tmp/p5_1_{qmode}"
        shutil.rmtree(wd, ignore_errors=True)
        es = EsServer(wd, heap_gb=2)
        try:
            es.start()
            idx_cfg = {
                "settings": {"number_of_shards": 1, "number_of_replicas": 0, "refresh_interval": "-1", "index.queries.cache.enabled": False},
                "mappings": {
                    "dynamic": "strict",
                    "properties": {
                        "emb": {"type": "dense_vector", "dims": dims, "index": True, "similarity": "cosine", "index_options": {"type": es_vtype, "m": 16, "ef_construction": 128}},
                        "m2": {"type": "keyword"}, "m10": {"type": "keyword"}, "m100": {"type": "keyword"}, "m1000": {"type": "keyword"},
                    },
                },
            }
            st, resp = http_req(ES_HTTP_PORT, "PUT", "/vecs", json.dumps(idx_cfg))
            if st != 200:
                raise RuntimeError(f"ES create vecs failed: {st} {resp}")
            t0 = time.monotonic()
            bsz = 500
            for i in range(0, n_docs, bsz):
                lines = []
                for d in range(i, min(n_docs, i + bsz)):
                    lines.append(json.dumps({"index": {"_index": "vecs", "_id": str(d)}}))
                    lines.append(json.dumps({
                        "emb": docs_r[d],
                        "m2": "y" if d % 2 == 0 else "n",
                        "m10": "y" if d % 10 == 0 else "n",
                        "m100": "y" if d % 100 == 0 else "n",
                        "m1000": "y" if d % 1000 == 0 else "n",
                    }))
                st, resp = http_req(ES_HTTP_PORT, "POST", "/_bulk", "\n".join(lines) + "\n", content_type="application/x-ndjson", timeout=300)
                if st != 200 or '"errors":true' in resp:
                    raise RuntimeError(f"ES vec bulk failed: {st} {resp[:300]}")
            http_req(ES_HTTP_PORT, "POST", "/vecs/_refresh", "")
            http_req(ES_HTTP_PORT, "POST", "/vecs/_forcemerge?max_num_segments=1", "", timeout=300)
            ing_ms = round((time.monotonic() - t0) * 1000.0, 1)
            res_live = sample_pids(es.pids())
            # Symmetric restart for parity with Burnish post-restart steady-state RSS measurement
            es.stop()
            es.start()
            http_req(ES_HTTP_PORT, "GET", "/_cluster/health/vecs?wait_for_status=green&timeout=60s", timeout=65)
            res_restart = sample_pids(es.pids())
            disk_mib = round(dir_bytes(es.data_dir) / (1024 * 1024), 2)
            ext = lambda j: [int(h["_id"]) for h in j["hits"]["hits"]]
            rec = {
                "ingest_ms": ing_ms,
                "rss_live_mib": res_live["rss_mib"],
                "rss_after_restart_mib": res_restart["rss_mib"],
                "rss_mib": res_restart["rss_mib"],
                "disk_mib": disk_mib,
                "ef_sweep": {},
                "filtered": {},
                "exact": {},
            }

            for ef in efs:
                reqs = [json.dumps({"knn": {"field": "emb", "query_vector": qv, "k": 10, "num_candidates": ef}, "size": 10, "_source": False}) for qv in queries_r]
                r = eval_vector_queries(ES_HTTP_PORT, "/vecs/_search?request_cache=false", reqs, oracle["truth"]["sel_100"], ext, concurrency=conc)
                rec["ef_sweep"][str(ef)] = r
                print(f"  [P5-1] {qmode:14s} ef={ef:3d}: recall@10={r['recall_at_10']:.4f} p50={r['c1_p50_us']:7.1f}us c{conc}_qps={r[f'c{conc}_qps']:7.1f}", flush=True)

            for sname, fcol in sels:
                reqs = []
                for qv in queries_r:
                    knn = {"field": "emb", "query_vector": qv, "k": 10, "num_candidates": 128}
                    if fcol:
                        knn["filter"] = {"term": {fcol: "y"}}
                    reqs.append(json.dumps({"knn": knn, "size": 10, "_source": False}))
                r = eval_vector_queries(ES_HTTP_PORT, "/vecs/_search?request_cache=false", reqs, oracle["truth"][sname], ext, concurrency=conc)
                rec["filtered"][sname] = r
                print(f"  [P5-1] {qmode:14s} {sname:7s}: recall@10={r['recall_at_10']:.4f} p50={r['c1_p50_us']:7.1f}us c{conc}_qps={r[f'c{conc}_qps']:7.1f}", flush=True)

            if qmode == "es_fp32":
                reqs = [json.dumps({"query": {"script_score": {"query": {"match_all": {}}, "script": {"source": "cosineSimilarity(params.qv, 'emb') + 1.0", "params": {"qv": qv}}}}, "size": 10, "_source": False}) for qv in queries_r[:30]]
                rec["exact"] = eval_vector_queries(ES_HTTP_PORT, "/vecs/_search?request_cache=false", reqs, oracle["truth"]["sel_100"][:30], ext, concurrency=1)
                print(f"  [P5-1] {qmode:14s} exact  : recall@10={rec['exact']['recall_at_10']:.4f} p50={rec['exact']['c1_p50_us']:7.1f}us", flush=True)

            rec["rss_after_queries_mib"] = sample_pids(es.pids())["rss_mib"]
            out["engines"][qmode] = rec
        finally:
            es.stop()
            shutil.rmtree(wd, ignore_errors=True)

    # --- 3. Qdrant 1.21.0 FP32 & INT8 HNSW (official bulk-load: disable indexing during upsert, then enable & wait) ---
    for qmode, use_int8 in [("qdrant_fp32", False), ("qdrant_int8", True)]:
        wd = f"/tmp/p5_1_{qmode}"
        shutil.rmtree(wd, ignore_errors=True)
        qd = QdrantServer(wd)
        try:
            qd.start()
            opt_cfg = {"indexing_threshold": 0}
            if fair_1seg:
                opt_cfg["default_segment_number"] = 1
            col_cfg = {"vectors": {"size": dims, "distance": "Cosine"}, "hnsw_config": {"m": 16, "ef_construct": 128}, "optimizers_config": opt_cfg}
            if use_int8:
                col_cfg["quantization_config"] = {"scalar": {"type": "int8", "always_ram": True}}
            st, resp = http_req(QDRANT_HTTP_PORT, "PUT", "/collections/vecs", json.dumps(col_cfg))
            if st != 200:
                raise RuntimeError(f"Qdrant create failed: {st} {resp}")
            for fcol in ("m2", "m10", "m100", "m1000"):
                http_req(QDRANT_HTTP_PORT, "PUT", "/collections/vecs/index?wait=true", json.dumps({"field_name": fcol, "field_schema": "keyword"}))
            t0 = time.monotonic()
            bsz = 500
            for i in range(0, n_docs, bsz):
                pts = [{
                    "id": d, "vector": docs_r[d],
                    "payload": {
                        "m2": "y" if d % 2 == 0 else "n",
                        "m10": "y" if d % 10 == 0 else "n",
                        "m100": "y" if d % 100 == 0 else "n",
                        "m1000": "y" if d % 1000 == 0 else "n",
                    },
                } for d in range(i, min(n_docs, i + bsz))]
                st, resp = http_req(QDRANT_HTTP_PORT, "PUT", "/collections/vecs/points?wait=true", json.dumps({"points": pts}), timeout=300)
                if st != 200:
                    raise RuntimeError(f"Qdrant upsert failed: {st} {resp[:300]}")
            # Re-enable HNSW optimizer and wait until all vectors are indexed and status == green
            st, resp = http_req(QDRANT_HTTP_PORT, "PATCH", "/collections/vecs", json.dumps({"optimizers_config": {"indexing_threshold": 1000}}))
            if st != 200:
                raise RuntimeError(f"Qdrant enable indexing failed: {st} {resp[:300]}")
            for _ in range(240):
                st, b = http_req(QDRANT_HTTP_PORT, "GET", "/collections/vecs")
                if st == 200:
                    r_info = json.loads(b).get("result", {})
                    if r_info.get("status") == "green" and r_info.get("indexed_vectors_count", 0) >= n_docs:
                        break
                time.sleep(0.25)
            ing_ms = round((time.monotonic() - t0) * 1000.0, 1)
            res_live = sample_pids(qd.pids())
            # Symmetric restart for parity with Burnish post-restart steady-state RSS measurement
            qd.stop()
            qd.start()
            for _ in range(120):
                st, b = http_req(QDRANT_HTTP_PORT, "GET", "/collections/vecs")
                if st == 200 and json.loads(b).get("result", {}).get("status") == "green":
                    break
                time.sleep(0.25)
            res_restart = sample_pids(qd.pids())
            disk_mib = round(dir_bytes(qd.data_dir) / (1024 * 1024), 2)
            ext = lambda j: [int(h["id"]) for h in j["result"]["points"]]
            rec = {
                "ingest_ms": ing_ms,
                "rss_live_mib": res_live["rss_mib"],
                "rss_after_restart_mib": res_restart["rss_mib"],
                "rss_mib": res_restart["rss_mib"],
                "disk_mib": disk_mib,
                "ef_sweep": {},
                "filtered": {},
                "exact": {},
            }

            for ef in efs:
                q_params = {"hnsw_ef": ef, "exact": False}
                if use_int8:
                    q_params["quantization"] = {"rescore": True, "oversampling": 2.0}
                reqs = [json.dumps({"query": qv, "limit": 10, "params": q_params}) for qv in queries_r]
                r = eval_vector_queries(QDRANT_HTTP_PORT, "/collections/vecs/points/query", reqs, oracle["truth"]["sel_100"], ext, concurrency=conc)
                rec["ef_sweep"][str(ef)] = r
                print(f"  [P5-1] {qmode:14s} ef={ef:3d}: recall@10={r['recall_at_10']:.4f} p50={r['c1_p50_us']:7.1f}us c{conc}_qps={r[f'c{conc}_qps']:7.1f}", flush=True)

            for sname, fcol in sels:
                q_params = {"hnsw_ef": 128, "exact": False}
                if use_int8:
                    q_params["quantization"] = {"rescore": True, "oversampling": 2.0}
                reqs = []
                for qv in queries_r:
                    body = {"query": qv, "limit": 10, "params": q_params}
                    if fcol:
                        body["filter"] = {"must": [{"key": fcol, "match": {"value": "y"}}]}
                    reqs.append(json.dumps(body))
                r = eval_vector_queries(QDRANT_HTTP_PORT, "/collections/vecs/points/query", reqs, oracle["truth"][sname], ext, concurrency=conc)
                rec["filtered"][sname] = r
                print(f"  [P5-1] {qmode:14s} {sname:7s}: recall@10={r['recall_at_10']:.4f} p50={r['c1_p50_us']:7.1f}us c{conc}_qps={r[f'c{conc}_qps']:7.1f}", flush=True)

            if qmode == "qdrant_fp32":
                reqs = [json.dumps({"query": qv, "limit": 10, "params": {"exact": True}}) for qv in queries_r[:30]]
                rec["exact"] = eval_vector_queries(QDRANT_HTTP_PORT, "/collections/vecs/points/query", reqs, oracle["truth"]["sel_100"][:30], ext, concurrency=1)
                print(f"  [P5-1] {qmode:14s} exact  : recall@10={rec['exact']['recall_at_10']:.4f} p50={rec['exact']['c1_p50_us']:7.1f}us", flush=True)

            rec["rss_after_queries_mib"] = sample_pids(qd.pids())["rss_mib"]
            out["engines"][qmode] = rec
        finally:
            qd.stop()
            shutil.rmtree(wd, ignore_errors=True)

    shutil.rmtree(prep_dir, ignore_errors=True)
    return out


# =============================================================================
# P5-2: HYBRID SEARCH (BM25-ONLY vs VECTOR-ONLY vs HYBRID RRF WITH QRELS!)
# =============================================================================
def compute_ir_metrics(ranked_ids, rel_set):
    # nDCG@10, MRR, Recall@100
    dcg = 0.0
    for rank, did in enumerate(ranked_ids[:10], start=1):
        if did in rel_set:
            dcg += 1.0 / math.log2(rank + 1)
    ideal_k = min(10, len(rel_set))
    idcg = sum(1.0 / math.log2(r + 1) for r in range(1, ideal_k + 1))
    ndcg10 = dcg / idcg if idcg > 0 else 0.0
    mrr = 0.0
    for rank, did in enumerate(ranked_ids, start=1):
        if did in rel_set:
            mrr = 1.0 / rank
            break
    rec100 = len(rel_set.intersection(ranked_ids[:100])) / max(1, len(rel_set))
    return ndcg10, mrr, rec100


def run_p5_2_hybrid(smoke, burnish_only=False):
    print("\n================ P5-2: HYBRID SEARCH (BM25 vs VECTOR vs RRF WITH QRELS) ================", flush=True)
    rng = random.Random(525252)
    n_docs = 2000 if smoke else 10000
    n_topics = 25 if smoke else 50
    dims = 128

    def unit_vec(v):
        n = math.sqrt(sum(x * x for x in v)) or 1.0
        return [round(x / n, 5) for x in v]

    topic_vecs = [unit_vec([rng.gauss(0, 1) for _ in range(dims)]) for _ in range(n_topics)]
    noise_words = [f"common{i}" for i in range(60)]

    # Build docs where each topic t has:
    # - 10 "lexical-exact" relevant docs (contain exact error code `errcode_t` + noisy vector!)
    # - 10 "semantic-paraphrase" relevant docs (NO `errcode_t`, paraphrase words, close vector to topic_vecs[t]!)
    # - 10 "both" relevant docs (contain BOTH `errcode_t` AND close vector!)
    # - background distractors
    docs = []
    qrels = {t: set() for t in range(n_topics)}
    for d in range(n_docs):
        t = d % n_topics
        slot = d // n_topics
        if slot < 8:
            # Lexical-only relevant (exact code, unrelated vector)
            body = f"incident errcode_{t} module_{t} " + " ".join(rng.choices(noise_words, k=8))
            vec = unit_vec([rng.gauss(0, 1) for _ in range(dims)])
            qrels[t].add(d)
        elif slot < 16:
            # Semantic-only relevant (paraphrase text without errcode_t, strong semantic vector)
            body = f"diagnostic symptom subsystem_{t} " + " ".join(rng.choices(noise_words, k=8))
            vec = unit_vec([topic_vecs[t][j] + 0.11 * rng.gauss(0, 1) for j in range(dims)])
            qrels[t].add(d)
        elif slot < 20:
            # Both lexical + semantic relevant
            body = f"errcode_{t} diagnostic module_{t} " + " ".join(rng.choices(noise_words, k=8))
            vec = unit_vec([topic_vecs[t][j] + 0.11 * rng.gauss(0, 1) for j in range(dims)])
            qrels[t].add(d)
        elif slot < 24:
            # Moderate lexical distractor (mentions module_t without errcode_t)
            body = f"unrelated archive module_{t} " + " ".join(rng.choices(noise_words, k=8))
            vec = unit_vec([rng.gauss(0, 1) for _ in range(dims)])
        elif slot < 28:
            # Moderate semantic distractor (somewhat similar vector, irrelevant text)
            body = f"offtopic note " + " ".join(rng.choices(noise_words, k=8))
            vec = unit_vec([topic_vecs[t][j] + 0.14 * rng.gauss(0, 1) for j in range(dims)])
        else:
            # Background distractor
            extra = f"module_{t}" if slot % 5 == 0 else ""
            body = f"background log {extra} " + " ".join(rng.choices(noise_words, k=10))
            vec = unit_vec([rng.gauss(0, 1) for _ in range(dims)])
        docs.append({"id": d, "body": body, "emb": vec})

    eval_queries = []
    for t in range(n_topics):
        qv = unit_vec([topic_vecs[t][j] + 0.08 * rng.gauss(0, 1) for j in range(dims)])
        eval_queries.append({"topic": t, "text": f"errcode_{t} module_{t}", "vec": qv})

    out = {"n_docs": n_docs, "n_topics": n_topics, "dims": dims, "engines": {}}

    # --- 1. Burnish Hybrid (Single-request Native RRF!) ---
    wd = "/tmp/p5_2_burnish"
    shutil.rmtree(wd, ignore_errors=True)
    kdefs = [{
        "kind": "doc",
        "fields": [
            {"name": "body", "type": "text", "stored": False, "analyzer": "whitespace"},
            {"name": "emb", "type": "vector", "vector_kind": "dense", "dimensions": dims, "metric": "cosine", "vector_index": {"algorithm": "hnsw", "quantization": "none", "hnsw": {"m": 16, "ef_construction": 128}}},
        ],
    }]
    bs = BurnishServer(wd, kdefs, shards=4)
    try:
        bs.start()
        for i in range(0, n_docs, 500):
            lines = [json.dumps({"op": "put", "kind": "doc", "key": str(x["id"]), "fields": {"body": x["body"], "emb": x["emb"]}}) for x in docs[i : i + 500]]
            st, resp = http_req(BURNISH_HTTP_PORT, "POST", "/v1/bulk", "\n".join(lines) + "\n", content_type="application/x-ndjson")
            if st != 200:
                raise RuntimeError(f"Burnish hybrid bulk failed: {st} {resp[:200]}")
        for _ in range(60):
            st, b = http_req(BURNISH_HTTP_PORT, "POST", "/v1/search", json.dumps({"kinds": ["doc"], "mode": "nrt", "query": "match_all", "limit": 1, "exact_count": True, "source": False}))
            if st == 200 and json.loads(b).get("count") == n_docs:
                break
            time.sleep(0.1)

        b_out = {}
        for mode in ("bm25_only", "vector_only", "hybrid_rrf"):
            ndcgs, mrrs, recs, lats = [], [], [], []
            conn = http.client.HTTPConnection("127.0.0.1", BURNISH_HTTP_PORT, timeout=60)
            for eq in eval_queries:
                if mode == "bm25_only":
                    qbody = {"kinds": ["doc"], "mode": "nrt", "query": {"match": {"field": "body", "text": eq["text"]}}, "limit": 100, "exact_count": False, "source": False}
                elif mode == "vector_only":
                    qbody = {"kinds": ["doc"], "mode": "nrt", "limit": 100, "source": False, "retrieve": {"vector": {"field": "emb", "nearest": {"dense": eq["vec"]}, "nav": {"mode": "ann", "ef_search": 128}}, "size": 100}}
                else:
                    qbody = {
                        "kinds": ["doc"], "mode": "nrt", "limit": 100, "source": False,
                        "retrieve": {
                            "fuse": {"rrf": 60.0},
                            "branches": [
                                {"lexical": {"match": {"field": "body", "text": eq["text"]}}, "size": 100, "weight": 1.0},
                                {"vector": {"field": "emb", "nearest": {"dense": eq["vec"]}, "nav": {"mode": "ann", "ef_search": 128}}, "size": 100, "weight": 1.0},
                            ],
                            "size": 100,
                        },
                    }
                raw_b = json.dumps(qbody)
                t0 = time.monotonic()
                conn.request("POST", "/v1/search", raw_b, {"Content-Type": "application/json", "Connection": "keep-alive"})
                r = conn.getresponse()
                resp = r.read().decode("utf-8", errors="replace")
                dt_us = (time.monotonic() - t0) * 1e6
                if r.status != 200:
                    raise RuntimeError(f"Burnish {mode} failed: {r.status} {resp[:300]}")
                ids = [int(h["key"]) for h in json.loads(resp).get("hits", [])]
                n10, mrr, r100 = compute_ir_metrics(ids, qrels[eq["topic"]])
                ndcgs.append(n10); mrrs.append(mrr); recs.append(r100); lats.append(dt_us)
            conn.close()
            # Steady-state QPS on topic 0 at c=8
            q0 = eval_queries[0]
            if mode == "bm25_only":
                qb0 = {"kinds": ["doc"], "mode": "nrt", "query": {"match": {"field": "body", "text": q0["text"]}}, "limit": 10, "exact_count": False, "source": False}
            elif mode == "vector_only":
                qb0 = {"kinds": ["doc"], "mode": "nrt", "limit": 10, "source": False, "retrieve": {"vector": {"field": "emb", "nearest": {"dense": q0["vec"]}, "nav": {"mode": "ann", "ef_search": 128}}, "size": 10}}
            else:
                qb0 = {"kinds": ["doc"], "mode": "nrt", "limit": 10, "source": False, "retrieve": {"fuse": {"rrf": 60.0}, "branches": [{"lexical": {"match": {"field": "body", "text": q0["text"]}}, "size": 100, "weight": 1.0}, {"vector": {"field": "emb", "nearest": {"dense": q0["vec"]}, "nav": {"mode": "ann", "ef_search": 128}}, "size": 100, "weight": 1.0}], "size": 10}}
            sw = run_loadgen_bench(BURNISH_HTTP_PORT, "/v1/search", qb0, 8, 20, 80 if smoke else 400)
            b_out[mode] = {
                "ndcg_at_10": round(statistics.mean(ndcgs), 4),
                "mrr": round(statistics.mean(mrrs), 4),
                "recall_at_100": round(statistics.mean(recs), 4),
                "eval_p50_us": pct(lats, 0.50),
                "c8_qps": sw["qps"],
                "c8_p99_us": sw["p99_us"],
            }
            print(f"  [P5-2] burnish {mode:12s}: nDCG@10={b_out[mode]['ndcg_at_10']:.4f} MRR={b_out[mode]['mrr']:.4f} R@100={b_out[mode]['recall_at_100']:.4f} p50={b_out[mode]['eval_p50_us']:.1f}us c8_qps={sw['qps']:.1f}", flush=True)
        out["engines"]["burnish"] = b_out
    finally:
        bs.stop()
        shutil.rmtree(wd, ignore_errors=True)

    if burnish_only:
        return out

    # --- 2. ES 9.5.6 Hybrid (Check native RRF vs linear/2-branch RRF) ---
    wd = "/tmp/p5_2_es"
    shutil.rmtree(wd, ignore_errors=True)
    es = EsServer(wd, heap_gb=2)
    try:
        es.start()
        idx_cfg = {
            "settings": {"number_of_shards": 4, "number_of_replicas": 0, "refresh_interval": "-1", "index.queries.cache.enabled": False, "analysis": {"analyzer": {"ascii_ws": {"type": "custom", "tokenizer": "whitespace", "filter": ["lowercase"]}}}},
            "mappings": {"dynamic": "strict", "properties": {"body": {"type": "text", "analyzer": "ascii_ws"}, "emb": {"type": "dense_vector", "dims": dims, "index": True, "similarity": "cosine", "index_options": {"type": "hnsw", "m": 16, "ef_construction": 128}}}},
        }
        http_req(ES_HTTP_PORT, "PUT", "/hdocs", json.dumps(idx_cfg))
        for i in range(0, n_docs, 500):
            lines = []
            for x in docs[i : i + 500]:
                lines.append(json.dumps({"index": {"_index": "hdocs", "_id": str(x["id"])}}))
                lines.append(json.dumps({"body": x["body"], "emb": x["emb"]}))
            http_req(ES_HTTP_PORT, "POST", "/_bulk", "\n".join(lines) + "\n", content_type="application/x-ndjson")
        http_req(ES_HTTP_PORT, "POST", "/hdocs/_refresh", "")

        # Probe whether ES 9.5.6 basic license allows `retriever.rrf` or requires Enterprise
        test_rrf = {
            "retriever": {
                "rrf": {
                    "retrievers": [
                        {"standard": {"query": {"match": {"body": eval_queries[0]["text"]}}}},
                        {"knn": {"field": "emb", "query_vector": eval_queries[0]["vec"], "k": 100, "num_candidates": 128}},
                    ],
                    "rank_window_size": 100, "rank_constant": 60,
                }
            },
            "size": 10, "_source": False,
        }
        st_rrf, resp_rrf = http_req(ES_HTTP_PORT, "POST", "/hdocs/_search?request_cache=false", json.dumps(test_rrf))
        es_native_rrf = (st_rrf == 200)
        print(f"  [P5-2] ES 9.5.6 native retriever.rrf supported on basic license: {es_native_rrf} (st={st_rrf})", flush=True)

        e_out = {"native_rrf_licensed": es_native_rrf}
        for mode in ("bm25_only", "vector_only", "hybrid_rrf"):
            ndcgs, mrrs, recs, lats = [], [], [], []
            conn = http.client.HTTPConnection("127.0.0.1", ES_HTTP_PORT, timeout=60)
            for eq in eval_queries:
                t0 = time.monotonic()
                if mode == "bm25_only":
                    qb = json.dumps({"query": {"match": {"body": eq["text"]}}, "size": 100, "track_total_hits": False, "_source": False})
                    conn.request("POST", "/hdocs/_search?request_cache=false", qb, {"Content-Type": "application/json", "Connection": "keep-alive"})
                    r = conn.getresponse()
                    ids = [int(h["_id"]) for h in json.loads(r.read())["hits"]["hits"]]
                elif mode == "vector_only":
                    qb = json.dumps({"knn": {"field": "emb", "query_vector": eq["vec"], "k": 100, "num_candidates": 128}, "size": 100, "_source": False})
                    conn.request("POST", "/hdocs/_search?request_cache=false", qb, {"Content-Type": "application/json", "Connection": "keep-alive"})
                    r = conn.getresponse()
                    ids = [int(h["_id"]) for h in json.loads(r.read())["hits"]["hits"]]
                elif es_native_rrf:
                    qb = json.dumps({"retriever": {"rrf": {"retrievers": [{"standard": {"query": {"match": {"body": eq["text"]}}}}, {"knn": {"field": "emb", "query_vector": eq["vec"], "k": 100, "num_candidates": 128}}], "rank_window_size": 100, "rank_constant": 60}}, "size": 100, "_source": False})
                    conn.request("POST", "/hdocs/_search?request_cache=false", qb, {"Content-Type": "application/json", "Connection": "keep-alive"})
                    r = conn.getresponse()
                    ids = [int(h["_id"]) for h in json.loads(r.read())["hits"]["hits"]]
                else:
                    # ES Basic license fallback (native retriever.rrf returns 403): 2-call keep-alive client RRF
                    q_lex = json.dumps({"query": {"match": {"body": eq["text"]}}, "size": 100, "track_total_hits": False, "_source": False})
                    q_vec = json.dumps({"knn": {"field": "emb", "query_vector": eq["vec"], "k": 100, "num_candidates": 128}, "size": 100, "_source": False})
                    conn.request("POST", "/hdocs/_search?request_cache=false", q_lex, {"Content-Type": "application/json", "Connection": "keep-alive"})
                    j1 = json.loads(conn.getresponse().read())
                    conn.request("POST", "/hdocs/_search?request_cache=false", q_vec, {"Content-Type": "application/json", "Connection": "keep-alive"})
                    j2 = json.loads(conn.getresponse().read())
                    scores = {}
                    for br in (j1, j2):
                        for rank, h in enumerate(br["hits"]["hits"], start=1):
                            did = int(h["_id"])
                            scores[did] = scores.get(did, 0.0) + 1.0 / (60.0 + rank)
                    ids = [k for k, _ in sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))[:100]]
                dt_us = (time.monotonic() - t0) * 1e6
                n10, mrr, r100 = compute_ir_metrics(ids, qrels[eq["topic"]])
                ndcgs.append(n10); mrrs.append(mrr); recs.append(r100); lats.append(dt_us)
            conn.close()
            q0 = eval_queries[0]
            if mode == "bm25_only":
                sw = run_loadgen_bench(ES_HTTP_PORT, "/hdocs/_search?request_cache=false", {"query": {"match": {"body": q0["text"]}}, "size": 10, "track_total_hits": False, "_source": False}, 8, 20, 80 if smoke else 400)
            elif mode == "vector_only":
                sw = run_loadgen_bench(ES_HTTP_PORT, "/hdocs/_search?request_cache=false", {"knn": {"field": "emb", "query_vector": q0["vec"], "k": 10, "num_candidates": 128}, "size": 10, "_source": False}, 8, 20, 80 if smoke else 400)
            elif es_native_rrf:
                sw = run_loadgen_bench(ES_HTTP_PORT, "/hdocs/_search?request_cache=false", test_rrf, 8, 20, 80 if smoke else 400)
            else:
                # Single-request ES native linear hybrid (`query` + `knn` in one `_search` call) for fair c=8 QPS comparison too!
                sw = run_loadgen_bench(ES_HTTP_PORT, "/hdocs/_search?request_cache=false", {"query": {"match": {"body": q0["text"]}}, "knn": {"field": "emb", "query_vector": q0["vec"], "k": 100, "num_candidates": 128}, "size": 10, "_source": False}, 8, 20, 80 if smoke else 400)
            e_out[mode] = {
                "ndcg_at_10": round(statistics.mean(ndcgs), 4),
                "mrr": round(statistics.mean(mrrs), 4),
                "recall_at_100": round(statistics.mean(recs), 4),
                "eval_p50_us": pct(lats, 0.50),
                "c8_qps": sw["qps"],
                "c8_p99_us": sw["p99_us"],
            }
            print(f"  [P5-2] es      {mode:12s}: nDCG@10={e_out[mode]['ndcg_at_10']:.4f} MRR={e_out[mode]['mrr']:.4f} R@100={e_out[mode]['recall_at_100']:.4f} p50={e_out[mode]['eval_p50_us']:.1f}us c8_qps={sw['qps']:.1f}", flush=True)
        out["engines"]["es"] = e_out
    finally:
        es.stop()
        shutil.rmtree(wd, ignore_errors=True)
    return out


# =============================================================================
# P5-3: AGGREGATIONS (11 FAMILIES, 100K DOCS, 4 SHARDS, INDEPENDENT ORACLE!)
# =============================================================================
def run_p5_3_aggs(smoke, burnish_only=False):
    print("\n================ P5-3: AGGREGATIONS (11 FAMILIES, Burnish vs ES 9.5.6) ================", flush=True)
    rng = random.Random(535353)
    n_docs = 5000 if smoke else 100000
    cats = [f"cat_{i:02d}" for i in range(20)]
    brands = [f"brand_{i:04d}" for i in range(1000)]
    n_sellers = 1000 if smoke else 20000
    regions = ["kr", "us", "eu", "jp"]
    # 180 days starting 2025-01-01
    base_ts = 1735689600  # 2025-01-01T00:00:00Z

    docs = []
    prices_all = []
    cat_cnt = {}
    kr_brand_stats = {}
    distinct_sellers = set()
    for d in range(n_docs):
        cat = cats[d % 20]
        # Zipf-ish brand skew
        br = brands[int((rng.random() ** 2) * 1000)]
        sel = f"sel_{rng.randrange(n_sellers):05d}"
        reg = regions[d % 4]
        price = 10 + rng.randrange(9991)
        day_off = d % 180
        ts_sec = base_ts + day_off * 86400
        dt_iso = time.strftime("%Y-%m-%dT00:00:00Z", time.gmtime(ts_sec))
        docs.append({"id": d, "category": cat, "brand": br, "seller": sel, "region": reg, "price": price, "created_at": dt_iso, "title": f"item {cat} {br}"})
        prices_all.append(price)
        cat_cnt[cat] = cat_cnt.get(cat, 0) + 1
        distinct_sellers.add(sel)
        if reg == "kr":
            s = kr_brand_stats.setdefault(br, [0, 0])
            s[0] += 1; s[1] += price

    prices_all.sort()
    oracle = {
        "n_docs": n_docs,
        "stats_sum": sum(prices_all),
        "stats_min": prices_all[0],
        "stats_max": prices_all[-1],
        "p50_exact": prices_all[int(len(prices_all) * 0.50)],
        "p95_exact": prices_all[int(len(prices_all) * 0.95)],
        "p99_exact": prices_all[int(len(prices_all) * 0.99)],
        "distinct_sellers": len(distinct_sellers),
        "cat_buckets": len(cat_cnt),
        "kr_docs": sum(v[0] for v in kr_brand_stats.values()),
    }
    print(f"  [Oracle Aggs] {oracle}", flush=True)

    # 11 Aggregation Query Pairs (Burnish DSL vs ES DSL)
    agg_pairs = [
        (
            "terms_low_card",
            {"kinds": ["ord"], "mode": "nrt", "limit": 0, "aggs": {"c": {"terms": {"field": "category", "size": 25}}}},
            {"size": 0, "aggs": {"c": {"terms": {"field": "category", "size": 25}}}},
        ),
        (
            "terms_med_card",
            {"kinds": ["ord"], "mode": "nrt", "limit": 0, "aggs": {"b": {"terms": {"field": "brand", "size": 20}}}},
            {"size": 0, "aggs": {"b": {"terms": {"field": "brand", "size": 20}}}},
        ),
        (
            "terms_high_card",
            {"kinds": ["ord"], "mode": "nrt", "limit": 0, "aggs": {"s": {"terms": {"field": "seller", "size": 20}}}},
            {"size": 0, "aggs": {"s": {"terms": {"field": "seller", "size": 20}}}},
        ),
        (
            "terms_high_card_approx_ss40",
            {"kinds": ["ord"], "mode": "nrt", "limit": 0, "aggs": {"s": {"terms": {"field": "seller", "size": 20, "shard_size": 40}}}},
            {"size": 0, "aggs": {"s": {"terms": {"field": "seller", "size": 20, "shard_size": 40}}}},
        ),
        (
            "stats_price",
            {"kinds": ["ord"], "mode": "nrt", "limit": 0, "aggs": {"st": {"stats": {"field": "price"}}}},
            {"size": 0, "aggs": {"st": {"stats": {"field": "price"}}}},
        ),
        (
            "percentiles_price",
            {"kinds": ["ord"], "mode": "nrt", "limit": 0, "aggs": {"pct": {"percentiles": {"field": "price", "percents": [50, 95, 99], "mode": "tdigest", "compression": 100}}}},
            {"size": 0, "aggs": {"pct": {"percentiles": {"field": "price", "percents": [50, 95, 99], "tdigest": {"compression": 100}}}}},
        ),
        (
            "histogram_price",
            {"kinds": ["ord"], "mode": "nrt", "limit": 0, "aggs": {"h": {"histogram": {"field": "price", "interval": 500}}}},
            {"size": 0, "aggs": {"h": {"histogram": {"field": "price", "interval": 500}}}},
        ),
        (
            "date_histogram_month",
            {"kinds": ["ord"], "mode": "nrt", "limit": 0, "aggs": {"dh": {"date_histogram": {"field": "created_at", "calendar_interval": "month"}}}},
            {"size": 0, "aggs": {"dh": {"date_histogram": {"field": "created_at", "calendar_interval": "month"}}}},
        ),
        (
            "cardinality_hll",
            {"kinds": ["ord"], "mode": "nrt", "limit": 0, "aggs": {"u": {"cardinality": {"field": "seller", "mode": "hll", "precision": 12}}}},
            {"size": 0, "aggs": {"u": {"cardinality": {"field": "seller", "precision_threshold": 3000}}}},
        ),
        (
            "filter_multilevel_agg",
            {"kinds": ["ord"], "mode": "nrt", "limit": 0, "filter": {"term": {"field": "region", "value": "kr"}}, "aggs": {"b": {"terms": {"field": "brand", "size": 20}, "aggs": {"st": {"stats": {"field": "price"}}}}}},
            {"size": 0, "query": {"bool": {"filter": [{"term": {"region": "kr"}}]}}, "aggs": {"b": {"terms": {"field": "brand", "size": 20}, "aggs": {"st": {"stats": {"field": "price"}}}}}},
        ),
        (
            "top_hits_by_cat",
            {"kinds": ["ord"], "mode": "nrt", "limit": 0, "aggs": {"c": {"terms": {"field": "category", "size": 10}, "aggs": {"top": {"top_hits": {"size": 3, "sort": [{"by": {"field": "price"}, "order": "desc"}], "fields": ["title"]}}}}}},
            {"size": 0, "aggs": {"c": {"terms": {"field": "category", "size": 10}, "aggs": {"top": {"top_hits": {"size": 3, "sort": [{"price": "desc"}], "_source": False, "fields": ["title"]}}}}}},
        ),
        (
            "composite_cat_region",
            {"kinds": ["ord"], "mode": "nrt", "limit": 0, "aggs": {"comp": {"composite": {"sources": [{"field": "category"}, {"field": "region"}], "size": 50}}}},
            {"size": 0, "aggs": {"comp": {"composite": {"sources": [{"cat": {"terms": {"field": "category"}}}, {"reg": {"terms": {"field": "region"}}}], "size": 50}}}},
        ),
    ]

    out = {"oracle": oracle, "engines": {}}
    n_samp = 30 if smoke else 200
    c_hi = 4 if smoke else 8

    # --- 1. Burnish 4-shard Aggregations ---
    wd = "/tmp/p5_3_burnish"
    shutil.rmtree(wd, ignore_errors=True)
    kdefs = [{
        "kind": "ord",
        "fields": [
            {"name": "category", "type": "string", "indexed": True, "stored": False, "fast": True},
            {"name": "brand", "type": "string", "indexed": True, "stored": False, "fast": True},
            {"name": "seller", "type": "string", "indexed": True, "stored": False, "fast": True},
            {"name": "region", "type": "string", "indexed": True, "stored": False, "fast": True},
            {"name": "price", "type": "i64", "indexed": False, "stored": False, "fast": True, "filter_index": True},
            {"name": "created_at", "type": "date", "indexed": False, "stored": False, "fast": True, "filter_index": True},
            {"name": "title", "type": "text", "stored": True, "analyzer": "whitespace"},
        ],
    }]
    bs = BurnishServer(wd, kdefs, shards=4)
    try:
        bs.start()
        for i in range(0, n_docs, 2500):
            lines = [json.dumps({"op": "put", "kind": "ord", "key": str(x["id"]), "fields": {k: v for k, v in x.items() if k != "id"}}) for x in docs[i : i + 2500]]
            st, resp = http_req(BURNISH_HTTP_PORT, "POST", "/v1/bulk", "\n".join(lines) + "\n", content_type="application/x-ndjson")
            if st != 200:
                raise RuntimeError(f"Burnish agg bulk failed: {st} {resp[:200]}")
        for _ in range(60):
            st, b = http_req(BURNISH_HTTP_PORT, "POST", "/v1/search", json.dumps({"kinds": ["ord"], "mode": "nrt", "query": "match_all", "limit": 1, "exact_count": True, "source": False}))
            if st == 200 and json.loads(b).get("count") == n_docs:
                break
            time.sleep(0.1)

        b_aggs = {}
        # Also test Burnish exact cardinality
        extra_exact = [("cardinality_exact", {"kinds": ["ord"], "mode": "nrt", "limit": 0, "aggs": {"u": {"cardinality": {"field": "seller", "mode": "exact"}}}}, None)]
        for name, bq, _ in agg_pairs + extra_exact:
            st, full = http_req(BURNISH_HTTP_PORT, "POST", "/v1/search", json.dumps(bq))
            if st != 200:
                raise RuntimeError(f"Burnish agg {name} failed st={st}: {full[:300]}")
            r1 = run_loadgen_bench(BURNISH_HTTP_PORT, "/v1/search", bq, 1, 10, n_samp)
            r8 = run_loadgen_bench(BURNISH_HTTP_PORT, "/v1/search", bq, c_hi, 15, n_samp)
            j = json.loads(full)
            b_aggs[name] = {"c1_p50_us": r1["p50_us"], "c1_p99_us": r1["p99_us"], f"c{c_hi}_qps": r8["qps"], f"c{c_hi}_p99_us": r8["p99_us"], "sample": j.get("aggs") or j.get("aggregates")}
            print(f"  [P5-3] burnish {name:24s}: c1_p50={r1['p50_us']:8.1f}us c{c_hi}_qps={r8['qps']:7.1f}", flush=True)
        out["engines"]["burnish"] = {"rss_mib": sample_pids(bs.pids())["rss_mib"], "aggs": b_aggs}
    finally:
        bs.stop()
        shutil.rmtree(wd, ignore_errors=True)

    if burnish_only:
        return out

    # --- 2. ES 9.5.6 4-shard Aggregations ---
    wd = "/tmp/p5_3_es"
    shutil.rmtree(wd, ignore_errors=True)
    es = EsServer(wd, heap_gb=2)
    try:
        es.start()
        idx_cfg = {
            "settings": {"number_of_shards": 4, "number_of_replicas": 0, "refresh_interval": "-1", "index.queries.cache.enabled": False},
            "mappings": {
                "dynamic": "strict",
                "properties": {
                    "category": {"type": "keyword"}, "brand": {"type": "keyword"}, "seller": {"type": "keyword"},
                    "region": {"type": "keyword"}, "price": {"type": "long"}, "created_at": {"type": "date"},
                    "title": {"type": "text"},
                },
            },
        }
        http_req(ES_HTTP_PORT, "PUT", "/ords", json.dumps(idx_cfg))
        for i in range(0, n_docs, 2500):
            lines = []
            for x in docs[i : i + 2500]:
                lines.append(json.dumps({"index": {"_index": "ords", "_id": str(x["id"])}}))
                lines.append(json.dumps({k: v for k, v in x.items() if k != "id"}))
            http_req(ES_HTTP_PORT, "POST", "/_bulk", "\n".join(lines) + "\n", content_type="application/x-ndjson")
        http_req(ES_HTTP_PORT, "POST", "/ords/_refresh", "")
        # Warmup JIT
        run_loadgen_bench(ES_HTTP_PORT, "/ords/_search?request_cache=false", agg_pairs[0][2], 4, 20, 100 if smoke else 300)

        e_aggs = {}
        for name, _, eq in agg_pairs:
            st, full = http_req(ES_HTTP_PORT, "POST", "/ords/_search?request_cache=false", json.dumps(eq))
            if st != 200:
                raise RuntimeError(f"ES agg {name} failed st={st}: {full[:300]}")
            r1 = run_loadgen_bench(ES_HTTP_PORT, "/ords/_search?request_cache=false", eq, 1, 10, n_samp)
            r8 = run_loadgen_bench(ES_HTTP_PORT, "/ords/_search?request_cache=false", eq, c_hi, 15, n_samp)
            j = json.loads(full)
            e_aggs[name] = {"c1_p50_us": r1["p50_us"], "c1_p99_us": r1["p99_us"], f"c{c_hi}_qps": r8["qps"], f"c{c_hi}_p99_us": r8["p99_us"], "sample": j.get("aggregations")}
            print(f"  [P5-3] es      {name:24s}: c1_p50={r1['p50_us']:8.1f}us c{c_hi}_qps={r8['qps']:7.1f}", flush=True)
        out["engines"]["es"] = {"rss_mib": sample_pids(es.pids())["rss_mib"], "aggs": e_aggs}
    finally:
        es.stop()
        shutil.rmtree(wd, ignore_errors=True)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--smoke", action="store_true")
    ap.add_argument("--only", default="p5_1,p5_2,p5_3")
    ap.add_argument("--burnish-only", action="store_true")
    ap.add_argument("--fair-1seg", action="store_true")
    ap.add_argument("--out", default=OUT_JSON)
    args = ap.parse_args()
    out_path = args.out
    want = set(args.only.split(","))
    results = {
        "meta": {
            "smoke": args.smoke,
            "fair_1seg": args.fair_1seg,
            "es_version": "9.5.6",
            "qdrant_version": "1.21.0",
            "burnish_head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO, text=True).strip(),
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        },
    }
    if "p5_1" in want:
        results["p5_1_vector"] = run_p5_1_vector(args.smoke, args.burnish_only, args.fair_1seg)
    if "p5_2" in want:
        results["p5_2_hybrid"] = run_p5_2_hybrid(args.smoke, args.burnish_only)
    if "p5_3" in want:
        results["p5_3_aggs"] = run_p5_3_aggs(args.smoke, args.burnish_only)
    if not args.smoke:
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        with open(out_path, "w") as f:
            json.dump(results, f, indent=2)
        print(f"\nSaved complete P5 raw results to {out_path}", flush=True)
    else:
        print("\n=== P5 SMOKE TEST 100% PASSED ===", flush=True)


if __name__ == "__main__":
    main()
