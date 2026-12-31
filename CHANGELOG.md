# Changelog

All notable changes to Burnish are documented in this file.

## [0.3.1] - 2026-12-31

Synchronized patch release of **Burnish** (`v0.3.1`) with [Wimble](https://github.com/tiger3p/wimble) (`v0.3.1`).

### Changed
- **4×4 register-tiled SIMD MaxSim rescoring (`ZS-509`)**: Upgrades the bundled Wimble kernel to `v0.3.1`, unifying plaintext (`mmap`) and `BREAT002` encrypted (`paged_blocks`) multi-vector MaxSim rescoring onto a single pure-Zig tiled SIMD path with precomputed per-row inverse cosine norms, canonical `f64` overflow/underflow/corruption fail-closed guards, and atomic per-document work-budget accounting (~4.7× faster per-document ColBERT MaxSim rescoring on Apple Silicon).

## [0.3.0] - 2026-12-31

Synchronized release of **Burnish** (`v0.3.0`) with [Wimble](https://github.com/tiger3p/wimble) (`v0.3.0`).

### Added
- **Zero-`MAP_ANONYMOUS` encrypted storage across all vector formats (`ZS-508`)**: Consumes Wimble `v0.3.0` block-paged `.vector`, `.hnsw`, and `.vextra` readers so `BREAT002` encrypted shards (`XChaCha20-Poly1305` and `AES-256-GCM`) index, patch, delete, merge, checkpoint, cold-restart, and search dense HNSW (`scalar8` / `binary`), sparse IDF, and MUVERA `multi_dense` collections with `0` bytes of anonymous `mmap` (`max_anon_map_bytes = 1` verified). Plaintext collections can also opt into `vector_index.on_disk = true` block paging per vector field.
- **MUVERA (`multi_dense`) multi-vector indexing & hybrid search**: Exposes Wimble `v0.3.0` `vector_index.algorithm = "muvera"` (deterministic Fixed-Dimensional Encoding + single-vector HNSW + exact SIMD MaxSim rescoring, including single-pass chunked rescoring on paged files) across HTTP/JSON collections, Meta-Raft schema replication, 4:1 geometric LSM graph compaction, and `burnish` CLI (`vector`, `hybrid`, `--field ...on_disk,quant=...`).

## [0.2.5] - 2026-12-30

### Fixed
- **macOS release archive & wheel OpenSSL 3 linkage**: Run `Configure OpenSSL 3 (macOS)` after `actions/setup-python@v5` in `.github/workflows/release.yml` (which previously overwrote `PKG_CONFIG_PATH` and caused `macos-15` release builds to link Homebrew `openssl@4` instead of `openssl@3`), assert `libssl.3.dylib`/`libcrypto.3.dylib` linkage via `otool -L`, and run a live `burnish up` + `Client.from_client_json` TLS handshake smoke test against the repaired wheel on all three release platforms.

## [0.2.4] - 2026-12-30

### Fixed
- **macOS `burnish-client` wheel architecture tag under `universal2` Python**: Normalize the macOS wheel platform tag in `bindings/python/setup.py` from `platform.machine()` (`arm64` / `x86_64`) rather than preserving `universal2` from framework Python installs, so `delocate-wheel` verifies and packages single-arch `libburnish_client.dylib` cleanly on `darwin-arm64` release runners.

## [0.2.3] - 2026-12-30

### Fixed
- **Linux `burnish up` TLS directory permission setup**: Open `tls/` with `.iterate = true` before calling `tls_dir.setPermissions(io, .fromMode(0o700))` so Linux `fchmod` does not fail with `EBADF` on an `O_PATH` directory descriptor (`std.Io.Dir.setPermissions` contract), and propagate permission failures instead of ignoring them.
- **Linux `x86_64` wheel repair & LTS release runner compatibility**: Use `auditwheel repair --plat auto` in `bindings/python/build_wheel.py` so `auditwheel` selects the widest compatible `manylinux` policy from ELF symbol versions rather than rejecting newer host glibc versions, and build release archives/wheels on `ubuntu-24.04` (`linux-x86_64`), `ubuntu-24.04-arm` (`linux-arm64`), and `macos-15` (`darwin-arm64`).

## [0.2.2] - 2026-12-30

### Added
- **Zero-config native launcher (`burnish up [dir]`, `ZS-496`)**: Bootstraps a self-contained directory (`data/`, in-process OpenSSL 3 ECDSA P-256 CA + localhost node TLS certs, private `0o600` `tls/client.token`, `burnish.yaml`, and ready-to-use `client.json`), auto-discovers bundled Admin Console static assets (`share/burnish/console`) and external tokenizer plugins (`lib/burnish/plugins/libburnish_*`), and delegates directly to `burnish serve`.
- **One-command prebuilt installation (`brew`, `install.sh`, and GitHub Release tarballs, `ZS-497`)**: Release tags now publish prebuilt `darwin-arm64`, `linux-x86_64`, and `linux-arm64` archives (including `burnish`, `burnish-http`, `libburnish_client`, bundled `bmo-ko` plugin, Admin Console SPA, `burnish-mcp`, and SHA-256 checksums), zero-argument fail-closed `install.sh`, and the [`tiger3p/homebrew-tap`](https://github.com/tiger3p/homebrew-tap) Homebrew formula (`brew install tiger3p/tap/burnish`).
- **Self-contained Python wheels (`burnish-client`, `ZS-498`)**: Bundles prebuilt `libburnish_client` inside platform wheels (`macosx_14_0_arm64`, `manylinux` `x86_64`/`aarch64` repaired via `delocate` / `auditwheel`) so Python users can install and connect without a Zig or C toolchain, plus `Client.from_client_json("<dir>")` for one-line connection to a `burnish up` instance.

### Changed
- **Native multi-arch GHCR container builds**: Switched `.github/workflows/release.yml` from single-runner QEMU emulation to native parallel `ubuntu-latest` (`linux/amd64`) + `ubuntu-24.04-arm` (`linux/arm64`) builds with OCI digest manifest merging (`~8.5x` faster release builds).

## [0.2.1] - 2026-12-30

Synchronized release of **Burnish** (`v0.2.1`) with [Wimble](https://github.com/tiger3p/wimble) (`v0.2.1`).

### Added
- **Zero-`MAP_ANONYMOUS` encrypted storage across all non-vector formats (`ZS-493`)**: Consumes Wimble `v0.2.1` block-paged `.column`, `.numlist`, `.bincol` (including internal `_entity_key`, spatial KD-trees, and GeoShapes), `.strcol`, COW column overlays (`cv.*`), and payload filter indexes (`fi.*`, `cv.*.fi`), and propagates `paged_blocks` into in-memory `Tracked` writers on encrypted shards. Non-vector collections under `BREAT002` at-rest encryption now index, `PATCH`, merge, checkpoint, cold-restart, sort, aggregate, and highlight with `0` bytes of anonymous `mmap` (`max_anon_map_bytes = 1` verified), while plaintext zero-copy `mmap` performance remains untouched.

### Fixed
- **Pre-proposal deterministic `400 invalid_input` normalization**: Malformed `.geo_point`, `.point`, Base64 `.binary`, integer `Overflow` / `InvalidCharacter`, `.json` (`InvalidJson`, `JsonTooComplex`), and overlong term (`TermTooLong`) inputs during single or bulk mutations now consistently return HTTP `400` (`invalid_input`, `outcome_unknown = false`) instead of leaking unhandled parser tags as `500 internal_failure`.

## [0.2.0] - 2026-12-30

Synchronized release of **Burnish** (`v0.2.0`) with [Wimble](https://github.com/tiger3p/wimble) (`v0.2.0`).

### Added
- **Cross-shard reverse-edge consistency barrier (`ZS-490`)**: Exact per-origin `DrainResult` (`.synced(ts)` vs `.deferred`) and per-`(source_shard, target_shard)` `waitReverseBarrier` (`ShardQueryOp.reverse_barrier = 15`, `RpcStatus.read_unavailable = 37`) close `[T1, T2)` forward/reverse snapshot asymmetry across nodes and fail closed with `ReadUnavailable` on `.fresh`/`.at_least` relational and `include` queries whenever participating target shards have deferred or resyncing reverse batches, while keeping `.nrt`, non-relational, single-shard, and unrelated-target queries unaffected.
- **Block-paged `BREAT002` encrypted storage (`ZS-491`)**: Consumes Wimble `v0.2.0` paged `.term`, `.idx`, `.pos`, `.offsets`, and `.store` readers alongside Burnish `BRBLK003` paged maps (including positional streaming fallback on map index generation), eliminating whole-file `MAP_ANONYMOUS` allocations across text/stored/offset/map files under at-rest encryption while keeping plaintext zero-copy `mmap` untouched.
- **Release & CI automation (`ZS-489`)**: Tag-triggered multi-arch (`linux/amd64`, `linux/arm64`) GHCR release workflow (`.github/workflows/release.yml`), expanded push CI (`test-raft-dst`, C/Python `DX-3`, TypeScript SDK unit tests, React UI `vitest` + build), and MCP parity (`get_entity` `source` array/object projection + `patch_entity` atomic `inc`).

### Changed
- **Unified Query DSL & response key consistency (`ZS-485`..`ZS-488`)**: Standardized search hit document key to `source` across HTTP/SDK/UI/MCP, unified query/aggregation/relation DSL validation, and hardened error propagation across cluster control, rebalancing, storage, and HTTP gateway layers.

### Fixed
- **PeerRpc teardown UAF**: `PeerRpc.destroy()` now joins all inbound `readerLoop` threads before freeing any `ReaderCtx`, preventing exiting reader threads from dereferencing freed sibling `ReaderCtx` entries during concurrent node shutdown/restart.

## [0.1.0] - 2026-12-29

Initial public release of **Burnish** (`v0.1.0`), consuming the standalone pure-Zig [Wimble](https://github.com/tiger3p/wimble) (`v0.1.0`) search kernel.

### Added
- **Multi-Raft Distributed Engine**: Pure-Zig Meta-Raft + per-shard Shard-Raft, shared segmented WAL (`SharedWal`), Hybrid Logical Clocks (HLC), Closed Timestamps, online shard split/merge, incremental backups, at-rest XChaCha20-Poly1305 encryption, and `BRIMAGE7` warm restart.
- **Unified Search, Vectors & Dynamic Multi-Hop Joins**: Global exact BM25, Dense HNSW / Sparse WAND / Hybrid RRF, cross-shard `DenseReverse CSR` N-hop joins, `OR(BM25, relation)` + relation scoring, 1-RTT recursive `include` hydration, and declarative scoring expressions.
- **Fast Column Updates & Atomic Numeric `PATCH`**: Atomic numeric `inc` (`i64`/`u64`/`f64`/`f32`) and Wimble COW `ValueImage` column-only `PATCH` (zero text re-tokenization, zero HNSW rebuild, zero new segment creation), plus 4:1 geometric LSM compaction for dense-vector shards.
- **Deterministic Error Isolation**: Per-document deterministic analysis/indexing errors return HTTP `400` without fencing healthy shards.
- **Plugin Ecosystem**: C ABI v1 query/reranker plugin loader (`include/burnish_plugin.h`) and external multilingual tokenizer plugin loader (`include/wimble_tokenizer_plugin.h`), with optional bundled `bmo-ko` plugin (`plugins/bmo-ko/`).
- **Clients, Gateway & Operations**: Native TLS SDK (`burnish_client`), standalone `burnish-http` REST/JSON gateway, `libburnish_client` C ABI + Python/TypeScript bindings, MCP server (`tools/mcp/`), React/TypeScript Admin Console (`ui/`), Docker / Docker Compose / Helm / systemd deployment manifests.
