# Burnish Python Client (`burnish-client`)

Thin standard-library `ctypes` binding over the native `libburnish_client` C ABI (`include/burnish_client.h`).
Zero external Python runtime dependencies; TLS framing, routing, backpressure, `RequestKey` idempotency,
and `outcome_unknown` semantics are delegated directly to `libburnish_client`.

## Build & Install

```sh
# 1. Build libburnish_client from the repository root
zig build c-client -Doptimize=ReleaseFast

# 2. Editable local install (optional)
pip install -e bindings/python
```

Point `BURNISH_CLIENT_LIB` to the compiled shared library if it is not located under `zig-out/lib/`.

## Live E2E Verification

Live cluster end-to-end verification (`bindings/python/test_e2e.py`) is executed automatically as part of
the product integration suite:

```sh
zig build test-product -Dtest-filter="DX-3"
```
