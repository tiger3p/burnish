"""Thin Python ctypes binding over libburnish_client C ABI (ZS-268).

Zero protocol reimplementation: delegates TLS framing, route cache, receive-credit
backpressure, auto_reobserve, RequestKey identity, and outcome_unknown directly to
the Zig native SDK shared library (`libburnish_client`).
"""

from __future__ import annotations

import ctypes
import enum
import json
import os
import sys
import threading
from pathlib import Path
from typing import Any, Callable, Optional, Sequence


BURNISH_CLIENT_ABI_VERSION = 1


class Status(enum.IntEnum):
    OK = 0
    INVALID_ARG = 1
    OUT_OF_MEMORY = 2
    NOT_READY = 3
    CLOSING = 4
    ACTIVE_CALL_LIMIT = 5
    INPUT_TOO_LARGE = 6
    INVALID_JSON = 7
    INVALID_DSL = 8
    OUTCOME_UNKNOWN = 9
    DEADLINE_EXCEEDED = 10
    TRANSPORT = 11
    SELF_JOIN = 12
    LEAKED_LEASES = 13
    INTERNAL = 14


class Operation(enum.IntEnum):
    PUT = 1
    PATCH = 2
    DELETE = 3


class Existence(enum.IntEnum):
    ANY = 0
    MISSING = 1
    PRESENT = 2


class CompletionKind(enum.IntEnum):
    RESULT = 1
    TRANSPORT_ERROR = 2


class ResultKind(enum.IntEnum):
    UNKNOWN = 0
    MUTATION = 1
    LOOKUP = 2
    SEARCH = 3
    PAGE_CLOSED = 4
    ROUTES = 5
    INGEST = 6
    FAILURE = 7
    ENTITY = 8
    SCHEMA = 9
    LAYOUT = 10
    MEMBERSHIP = 11
    OWNER = 12
    BACKUP = 13
    VERIFY_BACKUP = 14
    RESTORE = 15
    BY_QUERY = 16
    ROTATE_KEY = 17
    COLLECTION = 18
    COLLECTIONS = 19
    COLLECTION_GET = 20
    COLLECTION_UPDATE = 21
    COLLECTION_DROP = 22
    ANALYZE = 23
    IAM_AUTH = 24
    IAM_PRINCIPAL = 25
    IAM_ROLES = 26
    IAM_ROLE = 27
    IAM_USERS = 28
    IAM_USER = 29
    IAM_API_KEYS = 30
    IAM_API_KEY_CREATED = 31
    IAM_DELETED = 32
    ADMIN_CLUSTER = 33
    ADMIN_JOBS = 34
    ADMIN_BACKUPS = 35
    ADMIN_LOGS = 36


class BurnishError(RuntimeError):
    def __init__(self, status: int, message: str, payload: Optional[dict[str, Any]] = None) -> None:
        super().__init__(f"Burnish error ({status}): {message}")
        self.status = status
        self.payload = payload


class OutcomeUnknownError(BurnishError):
    """Raised when a mutating or ingest call may have committed despite failure."""

    def __init__(
        self,
        status: int,
        message: str,
        request_key: Optional[str] = None,
        payload: Optional[dict[str, Any]] = None,
    ) -> None:
        super().__init__(status, message, payload)
        self.request_key = request_key


class LeakedLeasesError(BurnishError):
    """Raised by Client.destroy() when Request or Result handles remain unreleased."""


class _Endpoint(ctypes.Structure):
    _fields_ = [
        ("host", ctypes.c_char_p),
        ("port", ctypes.c_uint16),
        ("server_name", ctypes.c_char_p),
    ]


class _ClientOptions(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_uint32),
        ("host", ctypes.c_char_p),
        ("port", ctypes.c_uint16),
        ("server_name", ctypes.c_char_p),
        ("trust_pem_file", ctypes.c_char_p),
        ("credential", ctypes.c_char_p),
        ("credential_len", ctypes.c_size_t),
        ("expected_domain_hex", ctypes.c_char_p),
        ("expected_client", ctypes.c_char_p),
        ("heap_bytes", ctypes.c_size_t),
        ("active_calls", ctypes.c_size_t),
        ("connections", ctypes.c_size_t),
        ("frame_bytes", ctypes.c_size_t),
        ("worker_count", ctypes.c_size_t),
        ("handshake_ns", ctypes.c_uint64),
        ("drain_ns", ctypes.c_uint64),
        ("certificate_bytes", ctypes.c_size_t),
        ("default_input_limit", ctypes.c_size_t),
        ("default_response_bytes", ctypes.c_size_t),
        ("default_deadline_ns", ctypes.c_uint64),
        ("endpoints", ctypes.POINTER(_Endpoint)),
        ("endpoint_count", ctypes.c_size_t),
    ]


class _CallOptions(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_uint32),
        ("response_bytes", ctypes.c_size_t),
        ("deadline_ns", ctypes.c_uint64),
        ("auto_reobserve", ctypes.c_bool),
    ]


class _MutationCond(ctypes.Structure):
    _fields_ = [
        ("existence", ctypes.c_int),
        ("revision_hex", ctypes.c_char_p),
        ("incarnation_hex", ctypes.c_char_p),
        ("schema_constraint_hex", ctypes.c_char_p),
    ]


class _Ticket(ctypes.Structure):
    _fields_ = [
        ("generation", ctypes.c_uint8 * 16),
        ("ordinal", ctypes.c_uint64),
    ]


class _Completion(ctypes.Structure):
    _fields_ = [
        ("kind", ctypes.c_int),
        ("result", ctypes.c_void_p),
        ("transport_status", ctypes.c_int),
        ("outcome_unknown", ctypes.c_bool),
    ]


_COMPLETED_CB = ctypes.CFUNCTYPE(None, ctypes.c_void_p, _Completion)
_CLOSED_CB = ctypes.CFUNCTYPE(None, ctypes.c_void_p, _Ticket)


class _Observer(ctypes.Structure):
    _fields_ = [
        ("context", ctypes.c_void_p),
        ("completed", _COMPLETED_CB),
        ("closed", _CLOSED_CB),
    ]


class _Statistics(ctypes.Structure):
    _fields_ = [
        ("prepaid_calls", ctypes.c_uint64),
        ("explicit_calls", ctypes.c_uint64),
        ("ready_wait_ns", ctypes.c_uint64),
        ("permit_wait_ns", ctypes.c_uint64),
        ("sent_frames", ctypes.c_uint64),
        ("received_frames", ctypes.c_uint64),
        ("sent_plaintext_bytes", ctypes.c_uint64),
        ("received_plaintext_bytes", ctypes.c_uint64),
        ("heap_used_bytes", ctypes.c_size_t),
        ("heap_limit_bytes", ctypes.c_size_t),
    ]


def _default_library_path() -> str:
    env_path = os.environ.get("BURNISH_CLIENT_LIB")
    if env_path:
        return env_path
    if sys.platform == "darwin":
        ext = ".dylib"
    elif sys.platform == "win32":
        ext = ".dll"
    else:
        ext = ".so"
    lib_name = f"libburnish_client{ext}"
    pkg_dir = Path(__file__).resolve().parent
    bundled = pkg_dir / "_lib" / lib_name
    if bundled.is_file():
        return str(bundled)
    # In-repo development layout (`bindings/python/burnish_client/__init__.py` -> `<repo>/zig-out/lib/`).
    for ancestor in pkg_dir.parents:
        candidate = ancestor / "zig-out" / "lib" / lib_name
        if candidate.is_file():
            return str(candidate)
    # Installed prefix locations (`brew`, `install.sh --prefix ~/.local`, virtualenv, `/usr/local`).
    for prefix in (
        Path(sys.prefix),
        Path.home() / ".local",
        Path("/opt/homebrew"),
        Path("/usr/local"),
    ):
        candidate = prefix / "lib" / lib_name
        if candidate.is_file():
            return str(candidate)
    return lib_name


def load_library(path: Optional[str] = None) -> ctypes.CDLL:
    lib = ctypes.CDLL(path or _default_library_path())

    lib.burnish_client_abi_version.argtypes = []
    lib.burnish_client_abi_version.restype = ctypes.c_uint32

    lib.burnish_status_message.argtypes = [ctypes.c_int]
    lib.burnish_status_message.restype = ctypes.c_char_p

    lib.burnish_client_options_init.argtypes = [ctypes.POINTER(_ClientOptions)]
    lib.burnish_client_options_init.restype = None

    lib.burnish_client_create.argtypes = [ctypes.POINTER(_ClientOptions), ctypes.POINTER(ctypes.c_void_p)]
    lib.burnish_client_create.restype = ctypes.c_int

    lib.burnish_client_await_ready.argtypes = [ctypes.c_void_p]
    lib.burnish_client_await_ready.restype = ctypes.c_int

    lib.burnish_client_domain_hex.argtypes = [ctypes.c_void_p, ctypes.c_char * 33]
    lib.burnish_client_domain_hex.restype = ctypes.c_int

    lib.burnish_client_call_capacity.argtypes = [ctypes.c_void_p]
    lib.burnish_client_call_capacity.restype = ctypes.c_size_t

    lib.burnish_client_statistics.argtypes = [ctypes.c_void_p, ctypes.POINTER(_Statistics)]
    lib.burnish_client_statistics.restype = ctypes.c_int

    lib.burnish_client_close.argtypes = [ctypes.c_void_p]
    lib.burnish_client_close.restype = None

    lib.burnish_client_join.argtypes = [ctypes.c_void_p]
    lib.burnish_client_join.restype = ctypes.c_int

    lib.burnish_client_destroy.argtypes = [ctypes.c_void_p]
    lib.burnish_client_destroy.restype = ctypes.c_int

    lib.burnish_request_mutation_json.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.POINTER(_MutationCond),
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.burnish_request_mutation_json.restype = ctypes.c_int

    lib.burnish_request_search_json.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.burnish_request_search_json.restype = ctypes.c_int

    lib.burnish_request_get_entity.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.burnish_request_get_entity.restype = ctypes.c_int

    lib.burnish_request_next_page.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.burnish_request_next_page.restype = ctypes.c_int

    lib.burnish_request_close_page.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.burnish_request_close_page.restype = ctypes.c_int

    lib.burnish_request_routes.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    lib.burnish_request_routes.restype = ctypes.c_int

    lib.burnish_request_lookup.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    lib.burnish_request_lookup.restype = ctypes.c_int

    lib.burnish_request_ingest_begin.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_char_p),
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.burnish_request_ingest_begin.restype = ctypes.c_int

    lib.burnish_request_ingest_append_json.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.burnish_request_ingest_append_json.restype = ctypes.c_int

    lib.burnish_request_ingest_seal.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.burnish_request_ingest_seal.restype = ctypes.c_int

    lib.burnish_request_ingest_get.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_uint64,
        ctypes.c_bool,
        ctypes.c_uint64,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.burnish_request_ingest_get.restype = ctypes.c_int

    lib.burnish_request_ingest_cancel.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_uint64,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.burnish_request_ingest_cancel.restype = ctypes.c_int

    lib.burnish_request_delete_by_query_json.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.burnish_request_delete_by_query_json.restype = ctypes.c_int

    lib.burnish_request_update_by_query_json.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.burnish_request_update_by_query_json.restype = ctypes.c_int

    lib.burnish_request_by_query_get.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_bool,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.burnish_request_by_query_get.restype = ctypes.c_int

    lib.burnish_request_by_query_cancel.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.burnish_request_by_query_cancel.restype = ctypes.c_int

    lib.burnish_request_retain.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    lib.burnish_request_retain.restype = ctypes.c_int

    lib.burnish_request_key.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t)]
    lib.burnish_request_key.restype = ctypes.c_void_p

    lib.burnish_request_release.argtypes = [ctypes.c_void_p]
    lib.burnish_request_release.restype = None

    lib.burnish_call_options_init.argtypes = [ctypes.POINTER(_CallOptions)]
    lib.burnish_call_options_init.restype = None

    lib.burnish_client_submit.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(_CallOptions),
        _Observer,
        ctypes.POINTER(_Ticket),
    ]
    lib.burnish_client_submit.restype = ctypes.c_int

    lib.burnish_client_cancel.argtypes = [ctypes.c_void_p, _Ticket]
    lib.burnish_client_cancel.restype = None

    lib.burnish_client_call_sync.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(_CallOptions),
        ctypes.POINTER(_Completion),
    ]
    lib.burnish_client_call_sync.restype = ctypes.c_int

    lib.burnish_result_kind.argtypes = [ctypes.c_void_p]
    lib.burnish_result_kind.restype = ctypes.c_int

    lib.burnish_result_outcome_unknown.argtypes = [ctypes.c_void_p]
    lib.burnish_result_outcome_unknown.restype = ctypes.c_bool

    lib.burnish_result_to_json.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_size_t),
    ]
    lib.burnish_result_to_json.restype = ctypes.c_int

    lib.burnish_result_release.argtypes = [ctypes.c_void_p]
    lib.burnish_result_release.restype = None

    lib.burnish_string_free.argtypes = [ctypes.c_void_p]
    lib.burnish_string_free.restype = None

    ver = lib.burnish_client_abi_version()
    if ver != BURNISH_CLIENT_ABI_VERSION:
        raise RuntimeError(f"libburnish_client ABI mismatch: expected {BURNISH_CLIENT_ABI_VERSION}, got {ver}")
    return lib


def _check(lib: ctypes.CDLL, status: int) -> None:
    if status == Status.OK:
        return
    msg = lib.burnish_status_message(status).decode("utf-8", errors="replace")
    if status == Status.LEAKED_LEASES:
        raise LeakedLeasesError(status, msg)
    if status == Status.OUTCOME_UNKNOWN:
        raise OutcomeUnknownError(status, msg)
    raise BurnishError(status, msg)


def _encode_cstr(value: str, name: str, *, allow_empty: bool = False) -> bytes:
    if not isinstance(value, str):
        raise BurnishError(Status.INVALID_ARG, f"{name} must be a str")
    if not allow_empty and len(value) == 0:
        raise BurnishError(Status.INVALID_ARG, f"{name} must be non-empty")
    if "\x00" in value:
        raise BurnishError(Status.INVALID_ARG, f"{name} must not contain NUL bytes")
    return value.encode("utf-8")


def _encode_hex_cstr(value: str, name: str) -> bytes:
    raw = _encode_cstr(value, name)
    try:
        raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise BurnishError(Status.INVALID_ARG, f"{name} must be ASCII hex") from exc
    return raw


class Request:
    """Owned handle to a prepared SDK request holding a client memory lease."""

    def __init__(self, lib: ctypes.CDLL, handle: ctypes.c_void_p) -> None:
        self._lib = lib
        self._handle: Optional[ctypes.c_void_p] = handle

    @property
    def key(self) -> Optional[str]:
        if not self._handle:
            return None
        n = ctypes.c_size_t(0)
        ptr = self._lib.burnish_request_key(self._handle, ctypes.byref(n))
        if not ptr:
            return None
        return ctypes.string_at(ptr, n.value).decode("utf-8")

    def retain(self) -> "Request":
        if not self._handle:
            raise BurnishError(Status.INVALID_ARG, "request already released or consumed")
        out = ctypes.c_void_p()
        _check(self._lib, self._lib.burnish_request_retain(self._handle, ctypes.byref(out)))
        return Request(self._lib, out)

    def release(self) -> None:
        if self._handle:
            h = self._handle
            self._handle = None
            self._lib.burnish_request_release(h)

    def __enter__(self) -> "Request":
        return self

    def __exit__(self, *_: object) -> None:
        self.release()

    def __del__(self) -> None:
        self.release()


class Result:
    """Owned handle to an SDK result holding a client memory lease."""

    def __init__(self, lib: ctypes.CDLL, handle: ctypes.c_void_p) -> None:
        self._lib = lib
        self._handle: Optional[ctypes.c_void_p] = handle

    @property
    def kind(self) -> ResultKind:
        if not self._handle:
            return ResultKind.UNKNOWN
        return ResultKind(self._lib.burnish_result_kind(self._handle))

    @property
    def outcome_unknown(self) -> bool:
        if not self._handle:
            return False
        return bool(self._lib.burnish_result_outcome_unknown(self._handle))

    def to_json(self, request_key: Optional[str] = None, domain_hex: Optional[str] = None) -> dict[str, Any]:
        if not self._handle:
            raise BurnishError(Status.INVALID_ARG, "result already released")
        rk_b = _encode_cstr(request_key, "request_key") if request_key is not None else None
        dom_b = _encode_hex_cstr(domain_hex, "domain_hex") if domain_hex is not None else None
        out_ptr = ctypes.c_void_p()
        out_len = ctypes.c_size_t(0)
        _check(
            self._lib,
            self._lib.burnish_result_to_json(
                self._handle,
                rk_b,
                len(rk_b) if rk_b else 0,
                dom_b,
                len(dom_b) if dom_b else 0,
                ctypes.byref(out_ptr),
                ctypes.byref(out_len),
            ),
        )
        try:
            raw = ctypes.string_at(out_ptr.value, out_len.value)
            return json.loads(raw.decode("utf-8"))
        finally:
            self._lib.burnish_string_free(out_ptr)

    def release(self) -> None:
        if self._handle:
            h = self._handle
            self._handle = None
            self._lib.burnish_result_release(h)

    def __enter__(self) -> "Result":
        return self

    def __exit__(self, *_: object) -> None:
        self.release()

    def __del__(self) -> None:
        self.release()


class Ticket:
    def __init__(self, raw: _Ticket) -> None:
        self._raw = raw
        self.generation = bytes(raw.generation)
        self.ordinal = int(raw.ordinal)


class Client:
    """Thin native Burnish SDK client backed by libburnish_client."""

    def __init__(
        self,
        *,
        host: Optional[str] = None,
        port: int = 0,
        endpoints: Optional[Sequence[Any]] = None,
        credential: str,
        trust_pem_file: Optional[str] = None,
        server_name: Optional[str] = None,
        expected_domain_hex: Optional[str] = None,
        expected_client: Optional[str] = None,
        heap_bytes: int = 32 * 1024 * 1024,
        active_calls: int = 32,
        connections: int = 4,
        frame_bytes: int = 64 * 1024,
        worker_count: int = 2,
        handshake_ns: int = 10_000_000_000,
        drain_ns: int = 5_000_000_000,
        certificate_bytes: int = 64 * 1024,
        default_input_limit: int = 512 * 1024,
        default_response_bytes: int = 512 * 1024,
        default_deadline_ns: int = 30_000_000_000,
        lib_path: Optional[str] = None,
    ) -> None:
        self._lib = load_library(lib_path)
        opts = _ClientOptions()
        self._lib.burnish_client_options_init(ctypes.byref(opts))

        ep_keepalive: list[bytes] = []
        ep_array = None
        if endpoints is not None and len(endpoints) > 0:
            ep_array = (_Endpoint * len(endpoints))()
            default_sn_b = _encode_cstr(server_name, "server_name") if server_name is not None else None
            if default_sn_b is not None:
                ep_keepalive.append(default_sn_b)
            for idx, item in enumerate(endpoints):
                if isinstance(item, dict):
                    eh = item.get("host")
                    raw_port = item.get("port")
                    esn = item.get("server_name")
                elif isinstance(item, (tuple, list)) and len(item) in (2, 3):
                    eh = item[0]
                    raw_port = item[1]
                    esn = item[2] if len(item) == 3 else None
                else:
                    raise BurnishError(Status.INVALID_ARG, "each endpoint must be (host, port[, server_name]) or dict")
                if isinstance(raw_port, bool) or not isinstance(raw_port, int):
                    raise BurnishError(Status.INVALID_ARG, "endpoint port must be an integer in 1..65535")
                ep_port = raw_port
                if not isinstance(eh, str) or not eh or ep_port <= 0 or ep_port > 65535:
                    raise BurnishError(Status.INVALID_ARG, "invalid endpoint host/port")
                eh_b = _encode_cstr(eh, "endpoint.host")
                ep_keepalive.append(eh_b)
                if esn is not None:
                    if not isinstance(esn, str) or not esn:
                        raise BurnishError(Status.INVALID_ARG, "endpoint server_name must be a non-empty string")
                    esn_b = _encode_cstr(esn, "endpoint.server_name")
                    ep_keepalive.append(esn_b)
                else:
                    esn_b = default_sn_b if default_sn_b is not None else eh_b
                ep_array[idx] = _Endpoint(host=eh_b, port=ep_port, server_name=esn_b)
            opts.endpoints = ep_array
            opts.endpoint_count = len(endpoints)
            opts.host = None
            opts.port = 0
            opts.server_name = default_sn_b
        else:
            if isinstance(port, bool) or not isinstance(port, int) or host is None or not isinstance(host, str) or not host or port <= 0 or port > 65535:
                raise BurnishError(Status.INVALID_ARG, "host and port (or non-empty endpoints) are required")
            host_b = _encode_cstr(host, "host")
            sname_b = _encode_cstr(server_name, "server_name") if server_name is not None else host_b
            ep_keepalive.extend([host_b, sname_b])
            opts.host = host_b
            opts.port = port
            opts.server_name = sname_b

        trust_b = _encode_cstr(trust_pem_file, "trust_pem_file") if trust_pem_file is not None else None
        cred_b = credential.encode("utf-8")
        if len(cred_b) == 0:
            raise BurnishError(Status.INVALID_ARG, "credential must be non-empty")
        dom_b = _encode_hex_cstr(expected_domain_hex, "expected_domain_hex") if expected_domain_hex is not None else None
        cli_b = _encode_cstr(expected_client, "expected_client") if expected_client is not None else None

        opts.trust_pem_file = trust_b
        opts.credential = cred_b
        opts.credential_len = len(cred_b)
        opts.expected_domain_hex = dom_b
        opts.expected_client = cli_b
        opts.heap_bytes = heap_bytes
        opts.active_calls = active_calls
        opts.connections = connections
        opts.frame_bytes = frame_bytes
        opts.worker_count = worker_count
        opts.handshake_ns = handshake_ns
        opts.drain_ns = drain_ns
        opts.certificate_bytes = certificate_bytes
        opts.default_input_limit = default_input_limit
        opts.default_response_bytes = default_response_bytes
        opts.default_deadline_ns = default_deadline_ns

        handle = ctypes.c_void_p()
        _check(self._lib, self._lib.burnish_client_create(ctypes.byref(opts), ctypes.byref(handle)))
        _ = (ep_keepalive, ep_array)
        self._handle: Optional[ctypes.c_void_p] = handle
        self._obs_lock = threading.Lock()
        self._obs_seq = 0
        self._inflight_observers: dict[int, tuple[Callable[[Optional[Result], bool, int], None], Callable[[Ticket], None]]] = {}

        # Persistent client-owned ctypes callback trampolines (never deallocated while executing).
        def _dispatch_completed(ctx: Any, comp: _Completion) -> None:
            res = Result(self._lib, ctypes.c_void_p(comp.result)) if comp.kind == CompletionKind.RESULT and comp.result else None
            try:
                token = int(ctx) if ctx is not None else 0
                with self._obs_lock:
                    entry = self._inflight_observers.get(token)
                if entry is not None:
                    entry[0](res, bool(comp.outcome_unknown), int(comp.transport_status))
            finally:
                if res is not None:
                    res.release()

        def _dispatch_closed(ctx: Any, raw_ticket: _Ticket) -> None:
            token = int(ctx) if ctx is not None else 0
            with self._obs_lock:
                entry = self._inflight_observers.pop(token, None)
            if entry is not None:
                entry[1](Ticket(raw_ticket))

        self._cb_completed = _COMPLETED_CB(_dispatch_completed)
        self._cb_closed = _CLOSED_CB(_dispatch_closed)

    @classmethod
    def from_client_json(cls, path: str | Path = "burnish-data", **overrides: Any) -> "Client":
        """Connect using `<dir>/client.json` (or a direct `client.json` path) created by `burnish up`."""
        target = Path(path).expanduser()
        if target.is_dir():
            target = target / "client.json"
        raw = json.loads(target.read_text(encoding="utf-8"))
        c = raw.get("client")
        if not isinstance(c, dict):
            raise BurnishError(Status.INVALID_JSON, f"missing 'client' object in {target}")

        base_dir = target.resolve().parent
        cred = c.get("credential")
        cred_file = c.get("credential_file")
        if (cred is None) == (cred_file is None):
            raise BurnishError(Status.INVALID_ARG, "client.json must set exactly one of credential or credential_file")
        if cred_file is not None:
            cf_path = Path(cred_file)
            if not cf_path.is_absolute():
                cf_path = base_dir / cf_path
            credential = cf_path.read_text(encoding="utf-8").rstrip("\r\n")
        else:
            credential = str(cred)

        trust_pem_file: Optional[str] = None
        trust = c.get("trust")
        if isinstance(trust, dict) and "file" in trust and trust["file"] is not None:
            tp = Path(str(trust["file"]))
            if not tp.is_absolute():
                tp = base_dir / tp
            trust_pem_file = str(tp)

        kwargs: dict[str, Any] = {
            "credential": credential,
            "trust_pem_file": trust_pem_file,
        }
        eps = c.get("endpoints")
        ep = c.get("endpoint")
        if isinstance(eps, list) and len(eps) > 0:
            kwargs["endpoints"] = [(str(item["host"]), int(item["port"]), item.get("server_name")) for item in eps]
        elif isinstance(ep, dict):
            kwargs["host"] = str(ep["host"])
            kwargs["port"] = int(ep["port"])
            if ep.get("server_name"):
                kwargs["server_name"] = str(ep["server_name"])
        if c.get("expected_domain_hex"):
            kwargs["expected_domain_hex"] = str(c["expected_domain_hex"])
        if c.get("expected_client"):
            kwargs["expected_client"] = str(c["expected_client"])
        kwargs.update(overrides)
        return cls(**kwargs)

    def _require_handle(self) -> ctypes.c_void_p:
        if not self._handle:
            raise BurnishError(Status.CLOSING, "client already destroyed")
        return self._handle

    def await_ready(self) -> None:
        _check(self._lib, self._lib.burnish_client_await_ready(self._require_handle()))

    def domain_hex(self) -> str:
        buf = (ctypes.c_char * 33)()
        _check(self._lib, self._lib.burnish_client_domain_hex(self._require_handle(), buf))
        return buf.value.decode("ascii")

    def call_capacity(self) -> int:
        return int(self._lib.burnish_client_call_capacity(self._require_handle()))

    def statistics(self) -> dict[str, int]:
        st = _Statistics()
        _check(self._lib, self._lib.burnish_client_statistics(self._require_handle(), ctypes.byref(st)))
        return {
            "prepaid_calls": st.prepaid_calls,
            "explicit_calls": st.explicit_calls,
            "ready_wait_ns": st.ready_wait_ns,
            "permit_wait_ns": st.permit_wait_ns,
            "sent_frames": st.sent_frames,
            "received_frames": st.received_frames,
            "sent_plaintext_bytes": st.sent_plaintext_bytes,
            "received_plaintext_bytes": st.received_plaintext_bytes,
            "heap_used_bytes": st.heap_used_bytes,
            "heap_limit_bytes": st.heap_limit_bytes,
        }

    def close(self) -> None:
        if self._handle:
            self._lib.burnish_client_close(self._handle)

    def join(self) -> None:
        if self._handle:
            _check(self._lib, self._lib.burnish_client_join(self._handle))

    def destroy(self) -> None:
        if self._handle:
            h = self._handle
            status = self._lib.burnish_client_destroy(h)
            if status == Status.OK:
                self._handle = None
                self._cb_completed = None
                self._cb_closed = None
                return
            _check(self._lib, status)

    def __enter__(self) -> "Client":
        try:
            self.await_ready()
        except BaseException:
            self.close()
            self.join()
            self.destroy()
            raise
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
        self.join()
        self.destroy()

    def build_mutation(
        self,
        op: Operation,
        kind: str,
        key: str,
        body: Optional[dict[str, Any]] = None,
        *,
        request_key: Optional[str] = None,
        existence: Existence = Existence.ANY,
        revision_hex: Optional[str] = None,
        incarnation_hex: Optional[str] = None,
        schema_constraint_hex: Optional[str] = None,
    ) -> Request:
        h = self._require_handle()
        kind_b = _encode_cstr(kind, "kind")
        key_b = _encode_cstr(key, "key")
        rk_b = _encode_cstr(request_key, "request_key") if request_key is not None else None
        body_b = json.dumps(body, separators=(",", ":")).encode("utf-8") if body is not None else None
        rev_b = _encode_hex_cstr(revision_hex, "revision_hex") if revision_hex is not None else None
        inc_b = _encode_hex_cstr(incarnation_hex, "incarnation_hex") if incarnation_hex is not None else None
        sc_b = _encode_hex_cstr(schema_constraint_hex, "schema_constraint_hex") if schema_constraint_hex is not None else None
        cond = _MutationCond(
            existence=int(existence),
            revision_hex=rev_b,
            incarnation_hex=inc_b,
            schema_constraint_hex=sc_b,
        )
        out = ctypes.c_void_p()
        _check(
            self._lib,
            self._lib.burnish_request_mutation_json(
                h,
                int(op),
                kind_b,
                len(kind_b),
                key_b,
                len(key_b),
                rk_b,
                len(rk_b) if rk_b is not None else 0,
                ctypes.byref(cond),
                body_b,
                len(body_b) if body_b is not None else 0,
                ctypes.byref(out),
            ),
        )
        return Request(self._lib, out)

    def build_search(self, dsl: dict[str, Any]) -> Request:
        raw = json.dumps(dsl, separators=(",", ":")).encode("utf-8")
        out = ctypes.c_void_p()
        _check(self._lib, self._lib.burnish_request_search_json(self._require_handle(), raw, len(raw), ctypes.byref(out)))
        return Request(self._lib, out)

    def build_get_entity(
        self,
        kind: str,
        key: str,
        options: Optional[dict[str, Any]] = None,
    ) -> Request:
        kind_b = _encode_cstr(kind, "kind")
        key_b = _encode_cstr(key, "key")
        opts_b = json.dumps(options, separators=(",", ":")).encode("utf-8") if options is not None else None
        out = ctypes.c_void_p()
        _check(
            self._lib,
            self._lib.burnish_request_get_entity(
                self._require_handle(),
                kind_b,
                len(kind_b),
                key_b,
                len(key_b),
                opts_b,
                len(opts_b) if opts_b is not None else 0,
                ctypes.byref(out),
            ),
        )
        return Request(self._lib, out)

    def build_next_page(self, cursor_hex: str, sequence: int, size: int) -> Request:
        cb = _encode_hex_cstr(cursor_hex, "cursor_hex")
        out = ctypes.c_void_p()
        _check(self._lib, self._lib.burnish_request_next_page(self._require_handle(), cb, len(cb), sequence, size, ctypes.byref(out)))
        return Request(self._lib, out)

    def build_close_page(self, cursor_hex: str) -> Request:
        cb = _encode_hex_cstr(cursor_hex, "cursor_hex")
        out = ctypes.c_void_p()
        _check(self._lib, self._lib.burnish_request_close_page(self._require_handle(), cb, len(cb), ctypes.byref(out)))
        return Request(self._lib, out)

    def build_routes(self) -> Request:
        out = ctypes.c_void_p()
        _check(self._lib, self._lib.burnish_request_routes(self._require_handle(), ctypes.byref(out)))
        return Request(self._lib, out)

    def build_lookup(self, original_req: Request) -> Request:
        if not original_req._handle:
            raise BurnishError(Status.INVALID_ARG, "original request already released")
        out = ctypes.c_void_p()
        _check(self._lib, self._lib.burnish_request_lookup(self._require_handle(), original_req._handle, ctypes.byref(out)))
        return Request(self._lib, out)

    def build_ingest_begin(self, kinds: Sequence[str], *, session_id_hex: Optional[str] = None) -> Request:
        if not kinds:
            raise BurnishError(Status.INVALID_ARG, "kinds must be non-empty")
        id_b = _encode_hex_cstr(session_id_hex, "session_id_hex") if session_id_hex is not None else None
        kinds_b = [_encode_cstr(k, "kind") for k in kinds]
        kinds_arr = (ctypes.c_char_p * len(kinds_b))(*kinds_b)
        out = ctypes.c_void_p()
        _check(
            self._lib,
            self._lib.burnish_request_ingest_begin(
                self._require_handle(),
                id_b,
                len(id_b) if id_b is not None else 0,
                kinds_arr,
                len(kinds_b),
                ctypes.byref(out),
            ),
        )
        return Request(self._lib, out)

    def build_ingest_append(
        self,
        session_id_hex: str,
        epoch: int,
        page: int,
        first: int,
        items: Sequence[dict[str, Any]],
    ) -> Request:
        id_b = _encode_hex_cstr(session_id_hex, "session_id_hex")
        raw = json.dumps(list(items), separators=(",", ":")).encode("utf-8")
        out = ctypes.c_void_p()
        _check(
            self._lib,
            self._lib.burnish_request_ingest_append_json(
                self._require_handle(),
                id_b,
                len(id_b),
                epoch,
                page,
                first,
                raw,
                len(raw),
                ctypes.byref(out),
            ),
        )
        return Request(self._lib, out)

    def build_ingest_seal(
        self,
        session_id_hex: str,
        epoch: int,
        pages: int,
        items: int,
        digest_hex: str,
    ) -> Request:
        id_b = _encode_hex_cstr(session_id_hex, "session_id_hex")
        dig_b = _encode_hex_cstr(digest_hex, "digest_hex")
        out = ctypes.c_void_p()
        _check(
            self._lib,
            self._lib.burnish_request_ingest_seal(
                self._require_handle(),
                id_b,
                len(id_b),
                epoch,
                pages,
                items,
                dig_b,
                len(dig_b),
                ctypes.byref(out),
            ),
        )
        return Request(self._lib, out)

    def build_ingest_get(
        self,
        session_id_hex: str,
        *,
        from_ordinal: int = 0,
        wait_for_terminal: Optional[int] = None,
    ) -> Request:
        id_b = _encode_hex_cstr(session_id_hex, "session_id_hex")
        out = ctypes.c_void_p()
        _check(
            self._lib,
            self._lib.burnish_request_ingest_get(
                self._require_handle(),
                id_b,
                len(id_b),
                from_ordinal,
                wait_for_terminal is not None,
                wait_for_terminal if wait_for_terminal is not None else 0,
                ctypes.byref(out),
            ),
        )
        return Request(self._lib, out)

    def build_ingest_cancel(self, session_id_hex: str, epoch: int) -> Request:
        id_b = _encode_hex_cstr(session_id_hex, "session_id_hex")
        out = ctypes.c_void_p()
        _check(
            self._lib,
            self._lib.burnish_request_ingest_cancel(
                self._require_handle(),
                id_b,
                len(id_b),
                epoch,
                ctypes.byref(out),
            ),
        )
        return Request(self._lib, out)

    def build_delete_by_query(
        self,
        body: dict[str, Any],
        *,
        task_id_hex: Optional[str] = None,
    ) -> Request:
        id_b = _encode_hex_cstr(task_id_hex, "task_id_hex") if task_id_hex is not None else None
        raw = json.dumps(body, separators=(",", ":")).encode("utf-8")
        out = ctypes.c_void_p()
        _check(
            self._lib,
            self._lib.burnish_request_delete_by_query_json(
                self._require_handle(),
                id_b,
                len(id_b) if id_b is not None else 0,
                raw,
                len(raw),
                ctypes.byref(out),
            ),
        )
        return Request(self._lib, out)

    def build_update_by_query(
        self,
        body: dict[str, Any],
        *,
        task_id_hex: Optional[str] = None,
    ) -> Request:
        id_b = _encode_hex_cstr(task_id_hex, "task_id_hex") if task_id_hex is not None else None
        raw = json.dumps(body, separators=(",", ":")).encode("utf-8")
        out = ctypes.c_void_p()
        _check(
            self._lib,
            self._lib.burnish_request_update_by_query_json(
                self._require_handle(),
                id_b,
                len(id_b) if id_b is not None else 0,
                raw,
                len(raw),
                ctypes.byref(out),
            ),
        )
        return Request(self._lib, out)

    def build_by_query_get(
        self,
        task_id_hex: str,
        *,
        wait_terminal: bool = False,
    ) -> Request:
        id_b = _encode_hex_cstr(task_id_hex, "task_id_hex")
        out = ctypes.c_void_p()
        _check(
            self._lib,
            self._lib.burnish_request_by_query_get(
                self._require_handle(),
                id_b,
                len(id_b),
                bool(wait_terminal),
                ctypes.byref(out),
            ),
        )
        return Request(self._lib, out)

    def build_by_query_cancel(self, task_id_hex: str) -> Request:
        id_b = _encode_hex_cstr(task_id_hex, "task_id_hex")
        out = ctypes.c_void_p()
        _check(
            self._lib,
            self._lib.burnish_request_by_query_cancel(
                self._require_handle(),
                id_b,
                len(id_b),
                ctypes.byref(out),
            ),
        )
        return Request(self._lib, out)

    def _make_call_options(
        self,
        *,
        response_bytes: int = 0,
        deadline_ns: int = 0,
        auto_reobserve: bool = False,
    ) -> _CallOptions:
        opts = _CallOptions()
        self._lib.burnish_call_options_init(ctypes.byref(opts))
        opts.response_bytes = response_bytes
        opts.deadline_ns = deadline_ns
        opts.auto_reobserve = auto_reobserve
        return opts

    def call_sync(
        self,
        req: Request,
        *,
        response_bytes: int = 0,
        deadline_ns: int = 0,
        auto_reobserve: bool = False,
    ) -> tuple[Optional[Result], bool, int]:
        """Execute a prepared Request synchronously, returning `(Result | None, outcome_unknown, transport_status)`."""
        if not req._handle:
            raise BurnishError(Status.INVALID_ARG, "request already released or consumed")
        h = self._require_handle()
        opts = self._make_call_options(
            response_bytes=response_bytes,
            deadline_ns=deadline_ns,
            auto_reobserve=auto_reobserve,
        )
        req_slot = ctypes.c_void_p(req._handle.value)
        comp = _Completion()
        status = self._lib.burnish_client_call_sync(h, ctypes.byref(req_slot), ctypes.byref(opts), ctypes.byref(comp))
        if not req_slot.value:
            req._handle = None
        _check(self._lib, status)
        if comp.kind == CompletionKind.RESULT:
            return Result(self._lib, ctypes.c_void_p(comp.result)), bool(comp.outcome_unknown), Status.OK
        return None, bool(comp.outcome_unknown), int(comp.transport_status)

    def submit_async(
        self,
        req: Request,
        on_completed: Callable[[Optional[Result], bool, int], None],
        on_closed: Callable[[Ticket], None],
        *,
        response_bytes: int = 0,
        deadline_ns: int = 0,
        auto_reobserve: bool = False,
    ) -> Ticket:
        """Submit an async call using the client's persistent ctypes trampolines.

        The `Result` passed to `on_completed` is valid only for the duration of the
        callback and is automatically released when `on_completed` returns.
        """
        if not req._handle:
            raise BurnishError(Status.INVALID_ARG, "request already released or consumed")
        h = self._require_handle()
        opts = self._make_call_options(
            response_bytes=response_bytes,
            deadline_ns=deadline_ns,
            auto_reobserve=auto_reobserve,
        )

        with self._obs_lock:
            self._obs_seq += 1
            token = self._obs_seq
            self._inflight_observers[token] = (on_completed, on_closed)

        obs = _Observer(context=ctypes.c_void_p(token), completed=self._cb_completed, closed=self._cb_closed)
        req_slot = ctypes.c_void_p(req._handle.value)
        raw_ticket = _Ticket()
        status = self._lib.burnish_client_submit(h, ctypes.byref(req_slot), ctypes.byref(opts), obs, ctypes.byref(raw_ticket))
        if not req_slot.value:
            req._handle = None
        if status != Status.OK:
            with self._obs_lock:
                self._inflight_observers.pop(token, None)
            _check(self._lib, status)
        return Ticket(raw_ticket)

    def cancel(self, ticket: Ticket) -> None:
        if self._handle:
            self._lib.burnish_client_cancel(self._handle, ticket._raw)

    def call_json(
        self,
        req: Request,
        *,
        response_bytes: int = 0,
        deadline_ns: int = 0,
        auto_reobserve: bool = False,
    ) -> dict[str, Any]:
        req_key = req.key
        try:
            res, unknown, tstatus = self.call_sync(
                req,
                response_bytes=response_bytes,
                deadline_ns=deadline_ns,
                auto_reobserve=auto_reobserve,
            )
        finally:
            req.release()
        if res is None:
            msg = self._lib.burnish_status_message(tstatus).decode("utf-8", errors="replace")
            if unknown:
                raise OutcomeUnknownError(tstatus, msg, request_key=req_key)
            raise BurnishError(tstatus, msg)
        with res:
            dom_hex = self.domain_hex() if res.kind == ResultKind.INGEST else None
            payload = res.to_json(request_key=req_key, domain_hex=dom_hex)
            if res.kind == ResultKind.FAILURE:
                if res.outcome_unknown:
                    raise OutcomeUnknownError(Status.OUTCOME_UNKNOWN, payload.get("code", "failure"), request_key=req_key, payload=payload)
                raise BurnishError(Status.INTERNAL, payload.get("code", "failure"), payload=payload)
            return payload

    def put(
        self,
        kind: str,
        key: str,
        body: dict[str, Any],
        *,
        request_key: Optional[str] = None,
        existence: Existence = Existence.ANY,
        revision_hex: Optional[str] = None,
        incarnation_hex: Optional[str] = None,
        schema_constraint_hex: Optional[str] = None,
        response_bytes: int = 0,
        deadline_ns: int = 0,
        auto_reobserve: bool = False,
    ) -> dict[str, Any]:
        req = self.build_mutation(
            Operation.PUT,
            kind,
            key,
            body,
            request_key=request_key,
            existence=existence,
            revision_hex=revision_hex,
            incarnation_hex=incarnation_hex,
            schema_constraint_hex=schema_constraint_hex,
        )
        return self.call_json(req, response_bytes=response_bytes, deadline_ns=deadline_ns, auto_reobserve=auto_reobserve)

    def patch(
        self,
        kind: str,
        key: str,
        body: dict[str, Any],
        *,
        request_key: Optional[str] = None,
        existence: Existence = Existence.ANY,
        revision_hex: Optional[str] = None,
        incarnation_hex: Optional[str] = None,
        schema_constraint_hex: Optional[str] = None,
        response_bytes: int = 0,
        deadline_ns: int = 0,
        auto_reobserve: bool = False,
    ) -> dict[str, Any]:
        req = self.build_mutation(
            Operation.PATCH,
            kind,
            key,
            body,
            request_key=request_key,
            existence=existence,
            revision_hex=revision_hex,
            incarnation_hex=incarnation_hex,
            schema_constraint_hex=schema_constraint_hex,
        )
        return self.call_json(req, response_bytes=response_bytes, deadline_ns=deadline_ns, auto_reobserve=auto_reobserve)

    def delete(
        self,
        kind: str,
        key: str,
        *,
        request_key: Optional[str] = None,
        existence: Existence = Existence.ANY,
        revision_hex: Optional[str] = None,
        incarnation_hex: Optional[str] = None,
        schema_constraint_hex: Optional[str] = None,
        response_bytes: int = 0,
        deadline_ns: int = 0,
        auto_reobserve: bool = False,
    ) -> dict[str, Any]:
        req = self.build_mutation(
            Operation.DELETE,
            kind,
            key,
            None,
            request_key=request_key,
            existence=existence,
            revision_hex=revision_hex,
            incarnation_hex=incarnation_hex,
            schema_constraint_hex=schema_constraint_hex,
        )
        return self.call_json(req, response_bytes=response_bytes, deadline_ns=deadline_ns, auto_reobserve=auto_reobserve)

    def search(self, dsl: dict[str, Any], *, response_bytes: int = 0, deadline_ns: int = 0) -> dict[str, Any]:
        return self.call_json(self.build_search(dsl), response_bytes=response_bytes, deadline_ns=deadline_ns)

    def get_entity(
        self,
        kind: str,
        key: str,
        options: Optional[dict[str, Any]] = None,
        *,
        response_bytes: int = 0,
        deadline_ns: int = 0,
    ) -> dict[str, Any]:
        return self.call_json(
            self.build_get_entity(kind, key, options=options),
            response_bytes=response_bytes,
            deadline_ns=deadline_ns,
        )

    def next_page(self, cursor_hex: str, sequence: int, size: int, *, response_bytes: int = 0, deadline_ns: int = 0) -> dict[str, Any]:
        return self.call_json(self.build_next_page(cursor_hex, sequence, size), response_bytes=response_bytes, deadline_ns=deadline_ns)

    def close_page(self, cursor_hex: str, *, response_bytes: int = 0, deadline_ns: int = 0) -> dict[str, Any]:
        return self.call_json(self.build_close_page(cursor_hex), response_bytes=response_bytes, deadline_ns=deadline_ns)

    def routes(self, *, response_bytes: int = 0, deadline_ns: int = 0) -> dict[str, Any]:
        return self.call_json(self.build_routes(), response_bytes=response_bytes, deadline_ns=deadline_ns)

    def delete_by_query(
        self,
        body: dict[str, Any],
        *,
        task_id_hex: Optional[str] = None,
        response_bytes: int = 0,
        deadline_ns: int = 0,
    ) -> dict[str, Any]:
        return self.call_json(
            self.build_delete_by_query(body, task_id_hex=task_id_hex),
            response_bytes=response_bytes,
            deadline_ns=deadline_ns,
        )

    def update_by_query(
        self,
        body: dict[str, Any],
        *,
        task_id_hex: Optional[str] = None,
        response_bytes: int = 0,
        deadline_ns: int = 0,
    ) -> dict[str, Any]:
        return self.call_json(
            self.build_update_by_query(body, task_id_hex=task_id_hex),
            response_bytes=response_bytes,
            deadline_ns=deadline_ns,
        )

    def get_by_query(
        self,
        task_id_hex: str,
        *,
        wait_terminal: bool = False,
        response_bytes: int = 0,
        deadline_ns: int = 0,
    ) -> dict[str, Any]:
        return self.call_json(
            self.build_by_query_get(task_id_hex, wait_terminal=wait_terminal),
            response_bytes=response_bytes,
            deadline_ns=deadline_ns,
        )

    def cancel_by_query(
        self,
        task_id_hex: str,
        *,
        response_bytes: int = 0,
        deadline_ns: int = 0,
    ) -> dict[str, Any]:
        return self.call_json(
            self.build_by_query_cancel(task_id_hex),
            response_bytes=response_bytes,
            deadline_ns=deadline_ns,
        )
