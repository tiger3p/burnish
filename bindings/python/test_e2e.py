"""Live Python ctypes E2E + lease-leak verification against a live ClusterNode (ZS-268)."""

from __future__ import annotations

import gc
import socket
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from burnish_client import (
    Client,
    Existence,
    LeakedLeasesError,
    Operation,
    OutcomeUnknownError,
    ResultKind,
    Status,
    BurnishError,
)


def run_drop_peer_check(lib_path: str, host: str, port: int, trust_pem: str, credential: str) -> int:
    with Client(
        host=host,
        port=port,
        server_name="localhost",
        trust_pem_file=trust_pem,
        credential=credential,
        worker_count=1,
        active_calls=4,
        connections=1,
        default_deadline_ns=5_000_000_000,
        lib_path=lib_path,
    ) as client:
        # 1. Transport drop mid-flight -> OutcomeUnknownError with pre-send request_key.
        try:
            client.put(
                "art",
                "py-ou-1",
                {"fields": {"title": "drop test"}},
                request_key="py-ou-key-1",
            )
            raise AssertionError("expected OutcomeUnknownError on mid-flight TLS drop")
        except OutcomeUnknownError as exc:
            assert exc.request_key == "py-ou-key-1", f"unexpected request_key: {exc.request_key!r}"

        # 2. Server-side `observation_failed` Failure -> OutcomeUnknownError with payload + request_key.
        try:
            client.put(
                "art",
                "ou-server-fail",
                {"fields": {"title": "server fail"}},
                request_key="py-ou-fail-key",
            )
            raise AssertionError("expected OutcomeUnknownError on server observation_failed")
        except OutcomeUnknownError as exc:
            assert exc.request_key == "py-ou-fail-key"
            assert exc.payload is not None and exc.payload.get("outcome_unknown") is True
    return 0


def main() -> int:
    if len(sys.argv) >= 7 and sys.argv[1] == "--drop-peer":
        _, _, lib_path, host, port_s, trust_pem, credential = sys.argv[:7]
        return run_drop_peer_check(lib_path, host, int(port_s), trust_pem, credential)
    if len(sys.argv) < 6:
        print("usage: test_e2e.py [--drop-peer] <lib_path> <host> <port> <trust_pem> <credential>", file=sys.stderr)
        return 2

    lib_path, host, port_s, trust_pem, credential = sys.argv[1:6]
    port = int(port_s)

    # 0. Verify strict validation (empty strings, embedded NUL, non-ASCII hex) & __enter__ cleanup on await_ready failure.
    for bad_kwargs in (
        {"expected_domain_hex": ""},
        {"expected_client": ""},
        {"trust_pem_file": ""},
        {"server_name": ""},
        {"expected_client": "bad\x00name"},
        {"expected_domain_hex": "한글"},
    ):
        try:
            Client(host=host, port=port, credential=credential, lib_path=lib_path, **bad_kwargs)
            raise AssertionError(f"expected INVALID_ARG for {bad_kwargs}")
        except BurnishError as exc:
            assert exc.status == Status.INVALID_ARG

    bad_cm = Client(
        host=host,
        port=port,
        server_name="localhost",
        trust_pem_file=trust_pem,
        credential="wrong-credential",
        worker_count=1,
        active_calls=2,
        connections=1,
        handshake_ns=1_000_000_000,
        default_deadline_ns=1_000_000_000,
        lib_path=lib_path,
    )
    try:
        with bad_cm:
            raise AssertionError("expected auth failure in __enter__")
    except BurnishError:
        pass
    assert bad_cm._handle is None, "__enter__ MUST clean up native handle on await_ready() failure"

    client = Client(
        host=host,
        port=port,
        server_name="localhost",
        trust_pem_file=trust_pem,
        credential=credential,
        expected_client="c-sdk",
        worker_count=2,
        active_calls=8,
        connections=2,
        lib_path=lib_path,
    )
    client.await_ready()
    assert len(client.domain_hex()) == 32
    assert client.call_capacity() == 8

    # Reject empty CAS strings and embedded NUL instead of silently disabling preconditions.
    for bad_mut in (
        {"revision_hex": ""},
        {"incarnation_hex": ""},
        {"schema_constraint_hex": ""},
        {"request_key": ""},
        {"revision_hex": "한글"},
        {"request_key": "rk\x00bad"},
    ):
        try:
            client.build_mutation(Operation.PUT, "author", "x", {"fields": {"name": "x"}}, **bad_mut)
            raise AssertionError(f"expected INVALID_ARG for {bad_mut}")
        except BurnishError as exc:
            assert exc.status == Status.INVALID_ARG

    # 1. PUT + pre-send RequestKey + retain + lookup_request reobservation + to_json() descriptor fallback
    req_put = client.build_mutation(
        Operation.PUT,
        "author",
        "py-auth-1",
        {"fields": {"name": "Grace", "rating": 97}},
    )
    rk = req_put.key
    assert rk is not None and len(rk) == 32
    retained = req_put.retain()
    res_put, unk, tstat = client.call_sync(req_put)
    assert req_put._handle is None and not unk and tstat == Status.OK and res_put is not None
    with res_put:
        put_doc = res_put.to_json()
        assert put_doc["status"] == "applied"
        assert put_doc["request_key"] == rk
        rev = put_doc["entity"]["revision"]
        inc = put_doc["entity"]["incarnation"]

    with client.build_lookup(retained) as lk_req:
        retained.release()
        res_lk, unk, tstat = client.call_sync(lk_req)
        assert not unk and tstat == Status.OK and res_lk is not None
        with res_lk:
            assert res_lk.kind == ResultKind.LOOKUP
            assert res_lk.to_json(request_key=rk)["status"] == "applied"

    # 2. PATCH CAS (revision_hex + incarnation_hex) succeed + stale CAS rejected + DELETE temp doc
    patched = client.patch(
        "author",
        "py-auth-1",
        {"fields": {"rating": 100}},
        request_key="py-patch-1",
        existence=Existence.PRESENT,
        revision_hex=rev,
        incarnation_hex=inc,
    )
    assert patched["status"] == "applied"

    stale = client.patch(
        "author",
        "py-auth-1",
        {"fields": {"rating": 101}},
        request_key="py-patch-2",
        existence=Existence.PRESENT,
        revision_hex=rev,
    )
    assert stale["status"] == "rejected" and stale["rejection"] == "revision_mismatch"

    # 2b. Point-GET (`get_entity` / `ResultKind.ENTITY`) E2E (`ZS-292`): found, filtered `source`, and missing.
    got_auth = client.get_entity("author", "py-auth-1", {"mode": "fresh", "source": ["name"]})
    assert got_auth["found"] is True
    assert got_auth["entity"]["present"] is True
    assert got_auth["_source"]["fields"] == {"name": "Grace"}
    got_missing = client.get_entity("author", "py-does-not-exist", {"mode": "fresh"})
    assert got_missing["found"] is False and "_source" not in got_missing

    client.put("author", "py-temp-del", {"fields": {"name": "Temp", "rating": 1}})
    deleted = client.delete("author", "py-temp-del")
    assert deleted["status"] == "applied"

    # 3. Explicit ingest session (begin -> append -> seal) + JSON DSL Search + Relation Join + Paging
    beg_req = client.build_ingest_begin(["art"])
    ing_id = beg_req.key
    assert ing_id is not None and len(ing_id) == 32
    beg_res = client.call_json(beg_req)
    assert beg_res["decision"] == "accepted"
    epoch = beg_res["handle"]["epoch"]

    ap_req = client.build_ingest_append(
        ing_id,
        epoch,
        0,
        0,
        [
            {"op": "put", "kind": "art", "key": "py-art-1", "fields": {"title": "python native sdk", "views": 800}, "references": {"by_author": [{"kind": "author", "key": "py-auth-1"}]}},
            {"op": "put", "kind": "art", "key": "py-art-2", "fields": {"title": "python native join", "views": 600}, "references": {"by_author": [{"kind": "author", "key": "py-auth-1"}]}},
        ],
    )
    ap_res = client.call_json(ap_req)
    assert ap_res["decision"] == "accepted"
    chain = ap_res["chain"]
    assert len(chain) == 64

    seal_res = client.call_json(client.build_ingest_seal(ing_id, epoch, 1, 2, chain))
    assert seal_res["complete"] is True

    get_res = client.call_json(client.build_ingest_get(ing_id, from_ordinal=0))
    assert get_res["complete"] is True

    beg2_req = client.build_ingest_begin(["art"])
    ing2_id = beg2_req.key
    assert ing2_id is not None and len(ing2_id) == 32
    beg2_res = client.call_json(beg2_req)
    can_res = client.call_json(client.build_ingest_cancel(ing2_id, beg2_res["handle"]["epoch"]))
    assert can_res["phase"] == "cancelled"

    page1 = client.search(
        {
            "kinds": ["art"],
            "query": {"term": {"field": "title", "value": "python"}},
            "filter": {
                "relation": {"field": "by_author", "direction": "outgoing", "targets": ["author"]},
            },
            "mode": "fresh",
            "limit": 1,
            "page": {"lifetime_ms": 30000},
        }
    )
    assert page1["count"] == 2
    cursor = page1["page"]["cursor"]
    page2 = client.next_page(cursor, 2, 1)
    assert len(page2["hits"]) == 1
    closed = client.close_page(cursor)
    assert closed["closed"] is True

    # 3b. Extended bulk (`clear`, `reference_edits`, `ttl_ms`) + `by_query` lifecycle (`ZS-319`)
    try:
        client.build_delete_by_query(
            {"id": "11" * 16, "kinds": ["art"]},
            task_id_hex="22" * 16,
        )
        raise AssertionError("expected INVALID_ARG on conflicting task_id_hex vs body.id")
    except BurnishError as exc:
        assert exc.status == Status.INVALID_ARG

    ext_beg = client.build_ingest_begin(["art"])
    ext_id = ext_beg.key
    assert ext_id is not None and len(ext_id) == 32
    ext_epoch = client.call_json(ext_beg)["handle"]["epoch"]
    ext_ap = client.call_json(
        client.build_ingest_append(
            ext_id,
            ext_epoch,
            0,
            0,
            [
                {
                    "op": "put",
                    "kind": "art",
                    "key": "py-ext-1",
                    "fields": {"title": "pyextinitial", "views": 321},
                    "references": {"by_author": [{"kind": "author", "key": "py-auth-1"}]},
                },
                {
                    "op": "patch",
                    "kind": "art",
                    "key": "py-ext-1",
                    "fields": {"title": "pyextpatched"},
                    "clear": ["views"],
                    "reference_edits": [
                        {"field": "by_author", "target": {"kind": "author", "key": "py-auth-1"}, "present": False}
                    ],
                    "ttl_ms": 600000,
                },
            ],
        )
    )
    ext_seal = client.call_json(client.build_ingest_seal(ext_id, ext_epoch, 1, 2, ext_ap["chain"]))
    assert ext_seal["complete"] is True

    ext_got = client.get_entity("art", "py-ext-1", {"mode": "fresh"})
    assert ext_got["found"] is True
    assert ext_got["_source"]["fields"]["title"] == "pyextpatched"
    assert "views" not in ext_got["_source"]["fields"]
    assert not ext_got["_source"].get("references", {}).get("by_author")

    ubq_req = client.build_update_by_query(
        {
            "kinds": ["art"],
            "query": {"term": {"field": "title", "value": "pyextpatched"}},
            "mode": "fresh",
            "wait_terminal": True,
            "patch": {"fields": {"views": 888}},
        }
    )
    ubq_id = ubq_req.key
    assert ubq_id is not None and len(ubq_id) == 32
    ubq_res = client.call_json(ubq_req)
    assert ubq_res["op"] == "update_by_query" and ubq_res["phase"] == "completed" and ubq_res["succeeded"] == 1
    assert ubq_res["id"] == ubq_id

    gbq_res = client.get_by_query(ubq_id, wait_terminal=True)
    assert gbq_res["id"] == ubq_id and gbq_res["terminal"] is True

    ext_upd = client.get_entity("art", "py-ext-1", {"mode": "fresh"})
    assert ext_upd["_source"]["fields"]["views"] == 888

    dbq_res = client.delete_by_query(
        {
            "kinds": ["art"],
            "query": {"term": {"field": "title", "value": "pyextpatched"}},
            "mode": "fresh",
            "wait_terminal": True,
        }
    )
    assert dbq_res["op"] == "delete_by_query" and dbq_res["phase"] == "completed" and dbq_res["succeeded"] == 1
    cbq_res = client.cancel_by_query(dbq_res["id"])
    assert cbq_res["id"] == dbq_res["id"] and cbq_res["terminal"] is True

    ext_gone = client.get_entity("art", "py-ext-1", {"mode": "fresh"})
    assert ext_gone["found"] is False

    # 4. Async Observer(on_completed, on_closed) + Ticket stress with gc.collect() inside on_closed
    for i in range(16):
        done_ev = threading.Event()
        observed: dict[str, object] = {}

        def on_completed(res, unknown, transport_status):
            observed["unknown"] = unknown
            observed["status"] = transport_status
            observed["kind"] = res.kind if res is not None else None

        def on_closed(ticket):
            # Force GC inside callback to verify persistent trampolines never UAF.
            gc.collect()
            observed["closed_ordinal"] = ticket.ordinal
            done_ev.set()

        async_req = client.build_routes()
        ticket = client.submit_async(async_req, on_completed, on_closed, auto_reobserve=True)
        assert async_req._handle is None
        assert done_ev.wait(timeout=5.0)
        assert observed["kind"] == ResultKind.ROUTES
        assert observed["closed_ordinal"] == ticket.ordinal
        if i == 0:
            client.cancel(ticket)  # No-op on already-closed ticket; exercises cancel FFI cleanly.

    # 5. Statistics + Intentional Lease-Leak Guard Verification
    stats = client.statistics()
    assert stats["sent_frames"] > 0 and stats["received_frames"] > 0

    leak_req = client.build_routes()
    held_res, _, _ = client.call_sync(leak_req)
    assert held_res is not None

    client.close()
    client.join()
    try:
        client.destroy()
        raise AssertionError("destroy() MUST raise LeakedLeasesError while Result is held")
    except LeakedLeasesError:
        pass

    held_res.release()
    client.destroy()

    # 6. Multi-seed failover check (`ZS-288`): Seed #1 is a closed port, Seed #2 is live,
    #    plus strict type/range validation on `endpoints` port and `server_name`.
    for bad_endpoints in (
        [(host, True, "localhost")],
        [(host, False, "localhost")],
        [(host, "not-a-port", "localhost")],
        [(host, 0, "localhost")],
        [(host, 70000, "localhost")],
        [(host, port, 123)],
        [(host, port, "")],
        [(host, port, "bad\x00name")],
        [{"host": host, "port": True, "server_name": "localhost"}],
        [{"host": host, "port": port, "server_name": 456}],
    ):
        try:
            Client(endpoints=bad_endpoints, trust_pem_file=trust_pem, credential=credential, lib_path=lib_path)
            raise AssertionError(f"expected INVALID_ARG for endpoints={bad_endpoints!r}")
        except BurnishError as exc:
            assert exc.status == Status.INVALID_ARG, f"expected INVALID_ARG, got {exc.status}"

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        dead_port = sock.getsockname()[1]
    with Client(
        endpoints=[(host, dead_port, "localhost"), {"host": host, "port": port, "server_name": "localhost"}],
        trust_pem_file=trust_pem,
        credential=credential,
        expected_client="c-sdk",
        worker_count=1,
        active_calls=4,
        connections=4,
        lib_path=lib_path,
    ) as ms_client:
        ms_routes = ms_client.routes()
        assert "routes" in ms_routes

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
