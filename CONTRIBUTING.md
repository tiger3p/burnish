# Contributing to Burnish

Thank you for your interest in contributing to **Burnish**!

## Architectural Boundaries

Before opening a pull request, please keep these boundaries in mind:

1. **Wimble Core lives in [`tiger3p/wimble`](https://github.com/tiger3p/wimble)**: Single-shard search, storage format, compression, and vector kernel changes belong in Wimble, not duplicated inside Burnish.
2. **License Boundary (`MIT` vs `PolyForm-Shield-1.0.0`)**: MIT-licensed client/protocol/runtime layers (`src/runtime/`, `src/protocol/`, `src/net/`, `src/sdk/`, `src/c_client/`) must never import server layers (`src/product/`, `src/cli/`, `src/http_gateway/`). This is enforced automatically by `src/product/architecture_guard_test.zig`.
3. **Gateway & C Client Isolation**: `src/http_gateway/` and `src/c_client/` consume only `burnish_client` (zero direct `src/product/` or `wimble_kernel` imports).
4. **No Blocking on Cooperative Loops**: Non-blocking event loops and cooperative executors must never run blocking I/O or `sleep` polling.

## Development Workflow

Requires **Zig `0.17.1`** and **OpenSSL 3** (`pkg-config` + `libssl`/`libcrypto`).

```sh
# Fast unit and architectural invariant tests
zig build test-product-unit --summary all

# Client SDK, wire protocol, HTTP gateway, and C ABI tests
zig build test-client --summary all

# Live multi-node & plugin E2E suites
zig build test-product-e2e --summary all

# Build CLI, HTTP gateway, and C shared library
zig build
```

## AI Assistance

If you used AI coding tools while preparing a pull request, please mention it in the PR description and ensure you understand and have tested every line you submit.

## License

Contributions to MIT-licensed directories are licensed under [MIT](LICENSES/MIT.txt); contributions to server/CLI/gateway/UI directories are licensed under [PolyForm-Shield-1.0.0](LICENSES/PolyForm-Shield-1.0.0.txt) (see [LICENSING.md](LICENSING.md)).
