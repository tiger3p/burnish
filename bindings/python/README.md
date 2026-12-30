# Burnish Python Client (`burnish-client`)

Thin standard-library `ctypes` SDK over the native `libburnish_client` C ABI (`include/burnish_client.h`).
Zero external Python runtime dependencies; TLS framing, routing, backpressure, `RequestKey` idempotency,
and `outcome_unknown` semantics are delegated directly to `libburnish_client`.

## Install Prebuilt Wheel (Zero Zig / C Compiler Required)

Self-contained binary wheels (bundling `libburnish_client` + OpenSSL) are attached to each
[GitHub Release](https://github.com/tiger3p/burnish/releases) for **macOS arm64**, **Linux x86_64**, and **Linux arm64**:

```sh
# Install directly from GitHub Releases (or `pip install burnish-client` when published on PyPI)
pip install --find-links https://github.com/tiger3p/burnish/releases/expanded_assets/v0.2.3 burnish-client
```

## Quick Example (with `burnish up`)

```python
from burnish_client import Client

# Reads endpoint, CA certificate, and private token from `./burnish-data/client.json`
with Client.from_client_json("burnish-data") as client:
    client.put("notes", "n1", {"fields": {"title": "hello from python"}})
    doc = client.get_entity("notes", "n1")
    hits = client.search({
        "kinds": ["notes"],
        "retrieve": {"lexical": {"match": {"field": "title", "text": "hello"}}},
        "mode": "fresh",
    })
```

## Build from Source

```sh
# 1. Build libburnish_client from the repository root
zig build c-client -Doptimize=ReleaseFast

# 2. Build a platform wheel bundling zig-out/lib/libburnish_client.{dylib,so}
python3 bindings/python/build_wheel.py --out-dir dist/wheels

# Or editable local install (uses zig-out/lib/ automatically, or BURNISH_CLIENT_LIB override)
pip install -e bindings/python
```

## Live E2E Verification

```sh
zig build test-product-e2e -Dtest-filter="DX-3"
```
