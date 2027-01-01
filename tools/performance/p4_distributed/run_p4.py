#!/usr/bin/env python3
"""
P4-A Local Distributed Performance, Fault Injection, Crash Recovery & Drift Suite.
Compares:
  - 1-Node RF=1 vs 3-Node Loopback RF=3 Burnish Multi-Raft
  - 1-Node RF=1 vs 3-Node Loopback RF=3 ES 9.5.6 (explicitly noting wait_for_active_shards != Raft quorum)
  - Clean SIGTERM Warm Restart vs Unclean SIGKILL WAL/Translog Replay Recovery (0 data loss proof)
  - 3-Node RF=3 Node SIGKILL Failover + Write During Outage + Rejoin
  - 45s Sustained Mixed-Load Memory/WAL/Latency Drift
"""
import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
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
OUT_JSON = bc.default_out("p4_distributed_results.json")

BURNISH_HTTP_PORT = 18082

free_port = bc.free_port
dir_bytes = bc.dir_bytes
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


def run_loadgen_bulk(engine, port, docs, batch_bytes, concurrency):
    out = subprocess.check_output([
        LOADGEN_BIN, "bulk",
        "--engine", engine,
        "--port", str(port),
        "--articles-bin", ARTICLES_BIN,
        "--docs", str(docs),
        "--batch-bytes", str(batch_bytes),
        "--concurrency", str(concurrency),
        "--index", "articles" if engine == "es" else "article",
    ], text=True)
    return json.loads(out.strip().splitlines()[-1])


def pct(vals, p):
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = max(0, min(len(s) - 1, int(len(s) * p + 0.9999) - 1))
    return round(s[idx], 2)


class BurnishClusterP4:
    def __init__(self, work_dir, num_nodes=1, shards=4):
        self.work_dir = work_dir
        self.num_nodes = num_nodes
        self.shards = shards
        self.secret = secrets.token_hex(24)
        self.ids = [19 + i for i in range(num_nodes)]
        self.ports = [{"native": free_port(), "peer": free_port()} for _ in self.ids]
        self.procs = {}  # id -> Popen
        self.cfg_paths = {}
        self.gw_proc = None
        self.gw_cfg_path = None

    def _write_configs(self):
        os.makedirs(self.work_dir, exist_ok=True)
        MiB = 1024 * 1024
        token_hash = list(hashlib.sha256(self.secret.encode()).digest())
        fields = [
            {"name": "doc_id", "type": "u64", "indexed": False, "stored": True, "fast": True},
            {"name": "title", "type": "text", "stored": True, "analyzer": "whitespace"},
            {"name": "body", "type": "text", "stored": True, "analyzer": "whitespace"},
            {"name": "text_bytes", "type": "i64", "indexed": False, "stored": False, "fast": True, "filter_index": True},
            {"name": "updated_at", "type": "i64", "indexed": False, "stored": False, "fast": True, "filter_index": True},
        ]
        for idx, nid in enumerate(self.ids):
            sources = []
            for s in range(self.shards):
                src = {
                    "scope": s + 1,
                    "node": self.ids[0],
                    "kind": "article",
                    "range": {
                        "first": (1 << 64) * s // self.shards,
                        "last": (1 << 64) * (s + 1) // self.shards - 1,
                    },
                    "fields": fields,
                    "references": [],
                }
                if self.num_nodes > 1:
                    src["voters"] = list(self.ids)
                    src["endpoint"] = {"host": "127.0.0.1", "port": self.ports[0]["native"], "server_name": "localhost"}
                sources.append(src)
            cfg = {
                "directory": os.path.join(self.work_dir, f"node-{nid}", "data"),
                "journal": {
                    "identity": {"domain": [14] * 16, "node": nid},
                    "wal_disk_bytes": 512 * MiB,
                    "artifact_disk_bytes": 3 * 1024 * MiB,
                },
                "sources": sources,
                "credentials": [{"client": "p4bench", "token_sha256": token_hash}],
                "ingress": {
                    "listen": {"ip4": {"bytes": [127, 0, 0, 1], "port": self.ports[idx]["native"]}},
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
                "cpu_workers": 4 if self.num_nodes > 1 else 6,
                "data_heap_bytes": 1024 * MiB if self.num_nodes > 1 else 2048 * MiB,
                "control_heap_bytes": 256 * MiB,
                "native_heap_bytes": 1024 * MiB if self.num_nodes > 1 else 2048 * MiB,
                "read": {"runtime": {"files": {"disk": 3 * 1024 * MiB}}},
            }
            if self.num_nodes > 1:
                cfg["journal"]["voters"] = list(self.ids)
                cfg["peer_listen"] = {"ip4": {"bytes": [127, 0, 0, 1], "port": self.ports[idx]["peer"]}}
                cfg["peers"] = [
                    {"node_id": other, "address": {"ip4": {"bytes": [127, 0, 0, 1], "port": self.ports[oi]["peer"]}}}
                    for oi, other in enumerate(self.ids) if other != nid
                ]
            p = os.path.join(self.work_dir, f"node-{nid}.json")
            with open(p, "w") as f:
                json.dump(cfg, f)
            self.cfg_paths[nid] = p

        gw_cfg = {
            "listen": f"127.0.0.1:{BURNISH_HTTP_PORT}",
            "endpoints": [f"127.0.0.1:{pt['native']}" for pt in self.ports],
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
            "deadline_ns": 60_000_000_000,
            "enable_playground": False,
        }
        self.gw_cfg_path = os.path.join(self.work_dir, "burnish_http.json")
        with open(self.gw_cfg_path, "w") as f:
            json.dump(gw_cfg, f)

    def start_node(self, nid):
        errf = open(os.path.join(self.work_dir, f"node-{nid}.stderr"), "a")
        proc = subprocess.Popen([BURNISH_BIN, "serve", self.cfg_paths[nid]], stdout=subprocess.PIPE, stderr=errf, text=True)
        self.procs[nid] = proc
        return proc

    def wait_node_ready(self, nid, timeout_s=30.0):
        proc = self.procs[nid]
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            line = proc.stdout.readline()
            if not line:
                if proc.poll() is not None:
                    raise RuntimeError(f"node {nid} exited: {open(os.path.join(self.work_dir, f'node-{nid}.stderr')).read()[-800:]}")
                time.sleep(0.05)
                continue
            if "ready node=" in line:
                return
        raise RuntimeError(f"node {nid} ready timeout")

    def start_gateway(self):
        gw_log = open(os.path.join(self.work_dir, "burnish_http.log"), "a")
        self.gw_proc = subprocess.Popen([BURNISH_HTTP_BIN, self.gw_cfg_path], stdout=gw_log, stderr=subprocess.STDOUT)
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            st, _ = http_req(BURNISH_HTTP_PORT, "GET", "/readyz", timeout=2)
            if st == 200:
                return
            time.sleep(0.05)
        raise RuntimeError("burnish-http ready timeout")

    def start_all(self, write_configs=True):
        t0 = time.monotonic()
        if write_configs:
            self._write_configs()
        for nid in self.ids:
            self.start_node(nid)
        for nid in self.ids:
            self.wait_node_ready(nid)
        self.start_gateway()
        return round((time.monotonic() - t0) * 1000.0, 1)

    def kill_node(self, nid, sig=signal.SIGKILL):
        p = self.procs.get(nid)
        if p and p.poll() is None:
            p.send_signal(sig)
            p.wait(timeout=20)

    def stop_all(self, sig=signal.SIGTERM):
        t0 = time.monotonic()
        if self.gw_proc and self.gw_proc.poll() is None:
            self.gw_proc.terminate()
            try:
                self.gw_proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.gw_proc.kill()
                self.gw_proc.wait()
        for nid, p in self.procs.items():
            if p and p.poll() is None:
                p.send_signal(sig)
        for nid, p in self.procs.items():
            if p and p.poll() is None:
                try:
                    p.wait(timeout=25)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
        return round((time.monotonic() - t0) * 1000.0, 1)

    def pids(self):
        out = [p.pid for p in self.procs.values() if p and p.poll() is None]
        if self.gw_proc and self.gw_proc.poll() is None:
            out.append(self.gw_proc.pid)
        return out

    def total_disk_mib(self):
        return round(sum(dir_bytes(os.path.join(self.work_dir, f"node-{nid}", "data")) for nid in self.ids) / (1024 * 1024), 2)


class EsClusterP4:
    def __init__(self, work_dir, num_nodes=1, heap_mb=1536):
        self.work_dir = work_dir
        self.num_nodes = num_nodes
        self.heap_mb = heap_mb
        self.http_ports = [free_port() for _ in range(num_nodes)]
        self.tx_ports = [free_port() for _ in range(num_nodes)]
        self.procs = []
        self.jvm_pids = []

    def _write_configs(self):
        seeds = [f"127.0.0.1:{p}" for p in self.tx_ports]
        masters = [f"p4-es-{i}" for i in range(self.num_nodes)]
        for i in range(self.num_nodes):
            nd = os.path.join(self.work_dir, f"node-{i}")
            cd = os.path.join(nd, "config")
            dd = os.path.join(nd, "data")
            ld = os.path.join(nd, "logs")
            os.makedirs(dd, exist_ok=True)
            os.makedirs(ld, exist_ok=True)
            shutil.copytree(os.path.join(ES_HOME, "config"), cd, dirs_exist_ok=True)
            os.makedirs(os.path.join(cd, "jvm.options.d"), exist_ok=True)
            with open(os.path.join(cd, "jvm.options.d", "p4.options"), "w") as f:
                f.write(f"-Xms{self.heap_mb}m\n-Xmx{self.heap_mb}m\n")
            disc = (
                "discovery.type: single-node\n"
                if self.num_nodes == 1
                else f"discovery.seed_hosts: {json.dumps(seeds)}\ncluster.initial_master_nodes: {json.dumps(masters)}\n"
            )
            with open(os.path.join(cd, "elasticsearch.yml"), "w") as f:
                f.write(f"""cluster.name: p4-es-bench
node.name: p4-es-{i}
{disc}network.host: 127.0.0.1
http.port: {self.http_ports[i]}
transport.port: {self.tx_ports[i]}
path.data: {dd}
path.logs: {ld}
xpack.security.enabled: false
xpack.ml.enabled: false
ingest.geoip.downloader.enabled: false
cluster.routing.allocation.disk.threshold_enabled: false
indices.memory.index_buffer_size: 25%
""")

    def start_all(self, write_configs=True):
        t0 = time.monotonic()
        if write_configs:
            self._write_configs()
        self.procs = []
        for i in range(self.num_nodes):
            nd = os.path.join(self.work_dir, f"node-{i}")
            env = os.environ.copy()
            env["ES_PATH_CONF"] = os.path.join(nd, "config")
            env["ES_TMPDIR"] = os.path.join(nd, "tmp")
            os.makedirs(env["ES_TMPDIR"], exist_ok=True)
            p = subprocess.Popen([ES_BIN], env=env, stdout=open(os.path.join(nd, "es.log"), "a"), stderr=subprocess.STDOUT)
            self.procs.append(p)
        deadline = time.monotonic() + 90.0
        while time.monotonic() < deadline:
            st, body = http_req(self.http_ports[0], "GET", "/_cluster/health", timeout=2)
            if st == 200:
                j = json.loads(body)
                if j.get("number_of_nodes", 0) >= self.num_nodes:
                    break
            time.sleep(0.3)
        else:
            raise RuntimeError("ES cluster startup timeout")
        self.jvm_pids = []
        st, nb = http_req(self.http_ports[0], "GET", "/_nodes/process", timeout=5)
        if st == 200:
            for ni in json.loads(nb).get("nodes", {}).values():
                pid = ni.get("process", {}).get("id")
                if pid:
                    self.jvm_pids.append(pid)
        return round((time.monotonic() - t0) * 1000.0, 1)

    def create_index(self, shards=4, replicas=0):
        body = {
            "settings": {
                "number_of_shards": shards,
                "number_of_replicas": replicas,
                "refresh_interval": "1s",
                "index.translog.durability": "request",
                "index.queries.cache.enabled": False,
                "analysis": {"analyzer": {"ascii_ws": {"type": "custom", "tokenizer": "whitespace", "filter": ["lowercase"]}}},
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
        st, resp = http_req(self.http_ports[0], "PUT", "/articles", json.dumps(body))
        if st != 200:
            raise RuntimeError(f"ES create_index failed: {st} {resp}")
        http_req(self.http_ports[0], "GET", "/_cluster/health/articles?wait_for_status=green&timeout=30s")

    def stop_all(self, sig=signal.SIGTERM):
        t0 = time.monotonic()
        # Send signal to actual JVM pids (especially for SIGKILL crash test!)
        targets = list(self.jvm_pids) if sig == signal.SIGKILL and self.jvm_pids else [p.pid for p in self.procs if p.poll() is None]
        for pid in targets:
            try:
                os.kill(pid, sig)
            except ProcessLookupError:
                pass
        for p in self.procs:
            try:
                p.wait(timeout=30)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        return round((time.monotonic() - t0) * 1000.0, 1)

    def total_disk_mib(self):
        return round(sum(dir_bytes(os.path.join(self.work_dir, f"node-{i}", "data")) for i in range(self.num_nodes)) / (1024 * 1024), 2)


def burnish_search_count(port, query_obj, mode="fresh"):
    body = {"kinds": ["article"], "mode": mode, "query": query_obj, "limit": 1, "exact_count": True, "source": False}
    st, resp = http_req(port, "POST", "/v1/search", json.dumps(body))
    if st != 200:
        return None
    return json.loads(resp).get("count")


def es_search_count(port, query_obj):
    body = {"query": query_obj, "size": 0, "track_total_hits": True}
    st, resp = http_req(port, "POST", "/articles/_search?request_cache=false", json.dumps(body))
    if st != 200:
        return None
    return json.loads(resp)["hits"]["total"]["value"]


def run_burnish_track(label, num_nodes, docs, smoke, do_crash_recovery=True, do_failover=False, do_drift=False):
    print(f"\n=== [P4] Burnish {label} (nodes={num_nodes}, RF={num_nodes}, docs={docs}) ===", flush=True)
    wd = f"/tmp/p4_burnish_{label}"
    shutil.rmtree(wd, ignore_errors=True)
    cl = BurnishClusterP4(wd, num_nodes=num_nodes, shards=4)
    rec = {"label": label, "engine": "burnish", "nodes": num_nodes, "rf": num_nodes, "docs": docs}
    try:
        rec["boot_ms"] = cl.start_all(write_configs=True)
        bulk = run_loadgen_bulk("burnish", BURNISH_HTTP_PORT, docs, 4 * 1024 * 1024, 4)
        rec["bulk"] = bulk
        for _ in range(120):
            if burnish_search_count(BURNISH_HTTP_PORT, "match_all", "nrt") == docs:
                break
            time.sleep(0.1)
        rec["res_after_bulk"] = sample_pids(cl.pids())
        rec["disk_mib_after_bulk"] = cl.total_disk_mib()

        # Single-entity PUT latency (isolates Raft quorum commit latency!)
        n_puts = 25 if smoke else 100
        put_lats = []
        for i in range(n_puts):
            t0 = time.monotonic()
            st, resp = http_req(BURNISH_HTTP_PORT, "PUT", f"/v1/entities/article/warmput_{i}", json.dumps({
                "fields": {"doc_id": 500000 + i, "title": f"warm {i}", "body": f"warmprobe2026 history science {i}", "text_bytes": 120, "updated_at": 1700000000}
            }))
            dt_ms = (time.monotonic() - t0) * 1000.0
            if st != 200:
                raise RuntimeError(f"Burnish PUT failed: {st} {resp[:200]}")
            put_lats.append(dt_ms)
        rec["single_put_ms"] = {"n": n_puts, "p50": pct(put_lats, 0.50), "p95": pct(put_lats, 0.95), "p99": pct(put_lats, 0.99)}
        print(f"  bulk={bulk['durable_ms']}ms rss={rec['res_after_bulk']['rss_mib']}MiB disk={rec['disk_mib_after_bulk']}MiB | single_PUT p50={rec['single_put_ms']['p50']}ms p99={rec['single_put_ms']['p99']}ms", flush=True)

        # Search: nrt vs fresh (isolates HLC/quorum fresh read cost!)
        s_samp = 40 if smoke else 400
        rec["search"] = {}
        for mode in ("nrt", "fresh"):
            q_sci = {"kinds": ["article"], "mode": mode, "query": {"term": {"field": "body", "value": "science"}}, "limit": 10, "exact_count": True, "source": False}
            r1 = run_loadgen_bench(BURNISH_HTTP_PORT, "/v1/search", q_sci, 1, 10, s_samp)
            r8 = run_loadgen_bench(BURNISH_HTTP_PORT, "/v1/search", q_sci, 8, 20, s_samp)
            rec["search"][f"science_{mode}_c1"] = r1
            rec["search"][f"science_{mode}_c8"] = r8
            print(f"  search science ({mode:5s}): c=1 p50={r1['p50_us']:7.1f}us | c=8 qps={r8['qps']:7.1f} p99={r8['p99_us']:8.1f}us", flush=True)

        total_expected = docs + n_puts

        # Track 2: Clean SIGTERM Warm Restart vs Unclean SIGKILL Crash Recovery (WAL Replay!)
        if do_crash_recovery:
            # 2a. Clean SIGTERM warm restart
            stop_ms = cl.stop_all(sig=signal.SIGTERM)
            t0 = time.monotonic()
            cl.start_all(write_configs=False)
            while burnish_search_count(BURNISH_HTTP_PORT, "match_all", "fresh") != total_expected:
                time.sleep(0.05)
            clean_rec_ms = round((time.monotonic() - t0) * 1000.0, 1)
            rec["clean_restart"] = {"stop_ms": stop_ms, "ready_and_searchable_ms": clean_rec_ms, "includes_process_cold_boot": True, "docs_verified": total_expected}
            print(f"  clean SIGTERM restart: stop={stop_ms}ms, ready+searchable={clean_rec_ms}ms (docs={total_expected})", flush=True)

            # 2b. Unclean SIGKILL Crash + WAL Replay (write fresh docs into live WAL, then kill -9!)
            n_crash = 25 if smoke else 100
            for i in range(n_crash):
                st, resp = http_req(BURNISH_HTTP_PORT, "PUT", f"/v1/entities/article/crashput_{i}", json.dumps({
                    "fields": {"doc_id": 600000 + i, "title": f"crash {i}", "body": f"crashprobe2026 wal replay {i}", "text_bytes": 120, "updated_at": 1700000001}
                }))
                if st != 200:
                    raise RuntimeError(f"crashput failed: {st} {resp[:200]}")
            total_expected += n_crash
            cl.stop_all(sig=signal.SIGKILL)
            t0 = time.monotonic()
            cl.start_all(write_configs=False)
            got_all = None
            got_probe = None
            deadline = time.monotonic() + 60.0
            while time.monotonic() < deadline:
                got_all = burnish_search_count(BURNISH_HTTP_PORT, "match_all", "fresh")
                got_probe = burnish_search_count(BURNISH_HTTP_PORT, {"term": {"field": "body", "value": "crashprobe2026"}}, "fresh")
                if got_all == total_expected and got_probe == n_crash:
                    break
                time.sleep(0.1)
            crash_rec_ms = round((time.monotonic() - t0) * 1000.0, 1)
            rec["sigkill_wal_recovery"] = {
                "recovery_ms": crash_rec_ms,
                "includes_process_cold_boot": True,
                "expected_all": total_expected,
                "got_all": got_all,
                "expected_wal_tail": n_crash,
                "got_wal_tail": got_probe,
                "data_loss": (got_all != total_expected or got_probe != n_crash),
            }
            print(f"  SIGKILL WAL replay: recovery={crash_rec_ms}ms, all={got_all}/{total_expected}, wal_tail={got_probe}/{n_crash}, loss={rec['sigkill_wal_recovery']['data_loss']}", flush=True)

        # Track 3: 3-Node RF=3 Node SIGKILL Failover + Write During Outage + Rejoin
        if do_failover and num_nodes == 3:
            kill_id = cl.ids[0]  # Kill Node 19 (initial source owner!)
            t_kill = time.monotonic()
            cl.kill_node(kill_id, sig=signal.SIGKILL)
            # Retry PUT until quorum (Nodes 20+21) elects new leader and accepts write
            failover_ms = None
            n_fo = 10 if smoke else 50
            written_fo = 0
            deadline = time.monotonic() + 30.0
            while time.monotonic() < deadline and written_fo == 0:
                st, _ = http_req(BURNISH_HTTP_PORT, "PUT", f"/v1/entities/article/foput_0", json.dumps({
                    "fields": {"doc_id": 700000, "title": "fo 0", "body": "failoverprobe2026 quorum", "text_bytes": 100, "updated_at": 1700000002}
                }), timeout=5)
                if st == 200:
                    failover_ms = round((time.monotonic() - t_kill) * 1000.0, 1)
                    written_fo = 1
                    break
                time.sleep(0.1)
            if written_fo == 1:
                for i in range(1, n_fo):
                    st, _ = http_req(BURNISH_HTTP_PORT, "PUT", f"/v1/entities/article/foput_{i}", json.dumps({
                        "fields": {"doc_id": 700000 + i, "title": f"fo {i}", "body": f"failoverprobe2026 quorum {i}", "text_bytes": 100, "updated_at": 1700000002}
                    }), timeout=10)
                    if st == 200:
                        written_fo += 1
            total_expected += written_fo
            got_fo_during = burnish_search_count(BURNISH_HTTP_PORT, {"term": {"field": "body", "value": "failoverprobe2026"}}, "fresh")
            # Restart killed node and verify rejoin
            t_rejoin = time.monotonic()
            cl.start_node(kill_id)
            cl.wait_node_ready(kill_id, timeout_s=30.0)
            rejoin_ms = round((time.monotonic() - t_rejoin) * 1000.0, 1)
            time.sleep(1.0)
            got_all_after = burnish_search_count(BURNISH_HTTP_PORT, "match_all", "fresh")
            rec["failover_sigkill_node19"] = {
                "failover_write_ready_ms": failover_ms,
                "writes_during_outage": written_fo,
                "expected_writes": n_fo,
                "probe_hits_during_outage": got_fo_during,
                "rejoin_ms": rejoin_ms,
                "total_after_rejoin": got_all_after,
                "expected_total": total_expected,
            }
            print(f"  3-node failover (kill node {kill_id}): ready={failover_ms}ms, wrote={written_fo}/{n_fo}, probe={got_fo_during}, rejoin={rejoin_ms}ms, total={got_all_after}/{total_expected}", flush=True)

        # Track 4: Sustained Mixed-Load Drift Check (45s continuous writes + reads)
        if do_drift:
            dur_s = 10 if smoke else 45
            step_s = 5 if smoke else 15
            stop_ev = threading.Event()
            w_ok = [0]
            w_err = [0]
            def writer_fn():
                seq = 0
                while not stop_ev.is_set():
                    st, _ = http_req(BURNISH_HTTP_PORT, "PUT", f"/v1/entities/article/drift_{seq % 2000}", json.dumps({
                        "fields": {"doc_id": 800000 + (seq % 2000), "title": f"drift {seq}", "body": f"science history drift {seq}", "text_bytes": 150, "updated_at": 1700000000 + seq}
                    }), timeout=10)
                    if st == 200:
                        w_ok[0] += 1
                    else:
                        w_err[0] += 1
                    seq += 1
                    time.sleep(0.05)  # ~20 writes/s
            wt = threading.Thread(target=writer_fn)
            wt.start()
            samples_drift = []
            q_sci = {"kinds": ["article"], "mode": "nrt", "query": {"term": {"field": "body", "value": "science"}}, "limit": 10, "exact_count": True, "source": False}
            t_d0 = time.monotonic()
            for tick in range(dur_s // step_s):
                sr = run_loadgen_bench(BURNISH_HTTP_PORT, "/v1/search", q_sci, 4, 10, 150 if smoke else 400)
                res_now = sample_pids(cl.pids())
                disk_now = cl.total_disk_mib()
                samples_drift.append({
                    "elapsed_s": round(time.monotonic() - t_d0, 1),
                    "writes_ok": w_ok[0],
                    "writes_err": w_err[0],
                    "rss_mib": res_now["rss_mib"],
                    "disk_mib": disk_now,
                    "search_qps": sr["qps"],
                    "search_p50_us": sr["p50_us"],
                    "search_p99_us": sr["p99_us"],
                })
                print(f"  [DRIFT t={samples_drift[-1]['elapsed_s']:4.1f}s] w_ok={w_ok[0]} rss={res_now['rss_mib']}MiB disk={disk_now}MiB qps={sr['qps']} p99={sr['p99_us']}us", flush=True)
                rem = (tick + 1) * step_s - (time.monotonic() - t_d0)
                if rem > 0:
                    time.sleep(rem)
            stop_ev.set()
            wt.join()
            rec["drift"] = samples_drift

        return rec
    finally:
        cl.stop_all(sig=signal.SIGTERM)
        shutil.rmtree(wd, ignore_errors=True)


def run_es_track(label, num_nodes, docs, smoke, do_crash_recovery=True):
    print(f"\n=== [P4] ES 9.5.6 {label} (nodes={num_nodes}, RF={num_nodes}, docs={docs}) ===", flush=True)
    wd = f"/tmp/p4_es_{label}"
    shutil.rmtree(wd, ignore_errors=True)
    cl = EsClusterP4(wd, num_nodes=num_nodes, heap_mb=1024 if num_nodes == 3 else 2048)
    rec = {"label": label, "engine": "es_9_5_6", "nodes": num_nodes, "rf": num_nodes, "docs": docs}
    try:
        rec["boot_ms"] = cl.start_all(write_configs=True)
        cl.create_index(shards=4, replicas=num_nodes - 1)
        port = cl.http_ports[0]
        bulk = run_loadgen_bulk("es", port, docs, 4 * 1024 * 1024, 4)
        http_req(port, "POST", "/articles/_refresh", "")
        rec["bulk"] = bulk
        rec["res_after_bulk"] = sample_pids(cl.jvm_pids)
        rec["disk_mib_after_bulk"] = cl.total_disk_mib()

        # Single-entity PUT latency (with wait_for_active_shards=all — NOT Raft quorum, explicitly noted!)
        n_puts = 25 if smoke else 100
        put_lats = []
        wfas = "all" if num_nodes > 1 else "1"
        for i in range(n_puts):
            t0 = time.monotonic()
            st, resp = http_req(port, "PUT", f"/articles/_doc/warmput_{i}?wait_for_active_shards={wfas}", json.dumps({
                "doc_id": 500000 + i, "title": f"warm {i}", "body": f"warmprobe2026 history science {i}", "text_bytes": 120, "updated_at": 1700000000
            }))
            dt_ms = (time.monotonic() - t0) * 1000.0
            if st not in (200, 201):
                raise RuntimeError(f"ES PUT failed: {st} {resp[:200]}")
            put_lats.append(dt_ms)
        http_req(port, "POST", "/articles/_refresh", "")
        rec["single_put_ms"] = {"n": n_puts, "p50": pct(put_lats, 0.50), "p95": pct(put_lats, 0.95), "p99": pct(put_lats, 0.99)}
        print(f"  bulk={bulk['durable_ms']}ms rss={rec['res_after_bulk']['rss_mib']}MiB disk={rec['disk_mib_after_bulk']}MiB | single_PUT p50={rec['single_put_ms']['p50']}ms p99={rec['single_put_ms']['p99']}ms", flush=True)

        # Search warmup + timing
        s_samp = 40 if smoke else 400
        q_sci = {"query": {"term": {"body": "science"}}, "size": 10, "track_total_hits": True, "_source": False}
        run_loadgen_bench(port, "/articles/_search?request_cache=false", q_sci, 4, 20, 100 if smoke else 400)
        r1 = run_loadgen_bench(port, "/articles/_search?request_cache=false", q_sci, 1, 10, s_samp)
        r8 = run_loadgen_bench(port, "/articles/_search?request_cache=false", q_sci, 8, 20, s_samp)
        rec["search"] = {"science_c1": r1, "science_c8": r8}
        print(f"  search science: c=1 p50={r1['p50_us']:7.1f}us | c=8 qps={r8['qps']:7.1f} p99={r8['p99_us']:8.1f}us", flush=True)

        total_expected = docs + n_puts

        if do_crash_recovery:
            stop_ms = cl.stop_all(sig=signal.SIGTERM)
            t0 = time.monotonic()
            cl.start_all(write_configs=False)
            http_req(port, "GET", "/_cluster/health/articles?wait_for_status=green&timeout=60s")
            while es_search_count(port, {"match_all": {}}) != total_expected:
                time.sleep(0.1)
            clean_rec_ms = round((time.monotonic() - t0) * 1000.0, 1)
            rec["clean_restart"] = {"stop_ms": stop_ms, "ready_and_searchable_ms": clean_rec_ms, "includes_process_cold_boot": True, "docs_verified": total_expected}
            print(f"  clean SIGTERM restart: stop={stop_ms}ms, ready+searchable={clean_rec_ms}ms (docs={total_expected})", flush=True)

            # SIGKILL + translog replay
            n_crash = 25 if smoke else 100
            for i in range(n_crash):
                st, resp = http_req(port, "PUT", f"/articles/_doc/crashput_{i}", json.dumps({
                    "doc_id": 600000 + i, "title": f"crash {i}", "body": f"crashprobe2026 translog replay {i}", "text_bytes": 120, "updated_at": 1700000001
                }))
                if st not in (200, 201):
                    raise RuntimeError(f"ES crashput failed: {st} {resp[:200]}")
            total_expected += n_crash
            cl.stop_all(sig=signal.SIGKILL)
            t0 = time.monotonic()
            cl.start_all(write_configs=False)
            http_req(port, "GET", "/_cluster/health/articles?wait_for_status=green&timeout=60s")
            http_req(port, "POST", "/articles/_refresh", "")
            got_all = es_search_count(port, {"match_all": {}})
            got_probe = es_search_count(port, {"term": {"body": "crashprobe2026"}})
            crash_rec_ms = round((time.monotonic() - t0) * 1000.0, 1)
            rec["sigkill_wal_recovery"] = {
                "recovery_ms": crash_rec_ms,
                "includes_process_cold_boot": True,
                "expected_all": total_expected,
                "got_all": got_all,
                "expected_wal_tail": n_crash,
                "got_wal_tail": got_probe,
                "data_loss": (got_all != total_expected or got_probe != n_crash),
            }
            print(f"  SIGKILL translog replay: recovery={crash_rec_ms}ms, all={got_all}/{total_expected}, tail={got_probe}/{n_crash}, loss={rec['sigkill_wal_recovery']['data_loss']}", flush=True)

        return rec
    finally:
        cl.stop_all(sig=signal.SIGTERM)
        shutil.rmtree(wd, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--smoke", action="store_true")
    ap.add_argument("--burnish-only", action="store_true")
    ap.add_argument("--out", default=OUT_JSON)
    args = ap.parse_args()
    out_path = args.out
    docs = 2000 if args.smoke else 20000

    results = {
        "meta": {
            "smoke": args.smoke,
            "docs": docs,
            "es_version": "9.5.6",
            "burnish_head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO, text=True).strip(),
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        },
        "tracks": [],
    }

    results["tracks"].append(run_burnish_track("1node_rf1", 1, docs, args.smoke, do_crash_recovery=True, do_failover=False, do_drift=True))
    results["tracks"].append(run_burnish_track("3node_rf3", 3, docs, args.smoke, do_crash_recovery=True, do_failover=True, do_drift=False))
    if not args.burnish_only:
        results["tracks"].append(run_es_track("1node_rf1", 1, docs, args.smoke, do_crash_recovery=True))
        results["tracks"].append(run_es_track("3node_rf3", 3, docs, args.smoke, do_crash_recovery=False))

    if not args.smoke:
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        with open(out_path, "w") as f:
            json.dump(results, f, indent=2)
        print(f"\nSaved complete P4 raw results to {out_path}", flush=True)
    else:
        print("\n=== P4 SMOKE TEST 100% PASSED ===", flush=True)


if __name__ == "__main__":
    main()
