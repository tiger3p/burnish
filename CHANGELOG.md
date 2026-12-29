# Changelog

All notable changes to Burnish are documented in this file.

## [0.1.0] - 2026-12-29

Initial public release of **Burnish** (`v0.1.0`), consuming the standalone pure-Zig [Wimble](https://github.com/tiger3p/wimble) (`v0.1.0`) search kernel.

### Added
- **Multi-Raft Distributed Engine**: Pure-Zig Meta-Raft + per-shard Shard-Raft, shared segmented WAL (`SharedWal`), Hybrid Logical Clocks (HLC), Closed Timestamps, online shard split/merge, incremental backups, at-rest XChaCha20-Poly1305 encryption, and `BRIMAGE7` warm restart.
- **Unified Search, Vectors & Dynamic Multi-Hop Joins**: Global exact BM25, Dense HNSW / Sparse WAND / Hybrid RRF, cross-shard `DenseReverse CSR` N-hop joins, `OR(BM25, relation)` + relation scoring, 1-RTT recursive `include` hydration, and declarative scoring expressions.
- **Fast Column Updates & Atomic Numeric `PATCH`**: Atomic numeric `inc` (`i64`/`u64`/`f64`/`f32`) and Wimble COW `ValueImage` column-only `PATCH` (zero text re-tokenization, zero HNSW rebuild, zero new segment creation), plus 4:1 geometric LSM compaction for dense-vector shards.
- **Deterministic Error Isolation**: Per-document deterministic analysis/indexing errors return HTTP `400` without fencing healthy shards.
- **Plugin Ecosystem**: C ABI v1 query/reranker plugin loader (`include/burnish_plugin.h`) and external multilingual tokenizer plugin loader (`include/wimble_tokenizer_plugin.h`), with optional bundled `bmo-ko` plugin (`plugins/bmo-ko/`).
- **Clients, Gateway & Operations**: Native TLS SDK (`burnish_client`), standalone `burnish-http` REST/JSON gateway, `libburnish_client` C ABI + Python/TypeScript bindings, MCP server (`tools/mcp/`), React/TypeScript Admin Console (`ui/`), Docker / Docker Compose / Helm / systemd deployment manifests.
