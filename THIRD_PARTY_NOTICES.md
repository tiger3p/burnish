# Third-Party Notices

Burnish incorporates, depends on, or links against the following third-party software and data. Original license texts and copyright notices are preserved alongside distributed binaries under `share/licenses/burnish/`.

## 1. `wimble` (Pure-Zig Search Kernel Dependency)
- **Upstream**: <https://github.com/tiger3p/wimble> (`v0.1.0`)
- **License**: MIT (`share/licenses/burnish/wimble/LICENSE`)
- **Transitive Notices**: Includes vendored `mecab-ko-zig` (BSD-3-Clause), MeCab-ko (BSD-3-Clause), and `mecab-ko-dic` (Apache-2.0) — see `share/licenses/burnish/wimble/THIRD_PARTY_NOTICES.md` and `share/licenses/burnish/mecab-ko-zig/`.

## 2. Zstandard (`zstd`)
- **Upstream**: <https://github.com/facebook/zstd> (`v1.5.7`, optional lazy build dependency linked by Burnish server/gateway)
- **License**: BSD-3-Clause (or GPLv2; distributed under BSD-3-Clause)
- **Installed Notice**: `share/licenses/burnish/zstd/LICENSE`

## 3. `bmo-ko` (Optional Korean Morphological Tokenizer Plugin, `plugins/bmo-ko/`)
- **Upstream**: <https://github.com/tiger3p/bmo-ko> (`v0.1.8`, pinned commit `09562b559eafc31122c35fc632a1fe7dc5de3287`)
- **License**: Apache-2.0
- **Usage**: Built and bundled into `libburnish_bmo_ko` + `libbmo` when building the optional plugin or Docker image (`WITH_BMO_KO=true`).

## 4. `raft-rs` Consensus Algorithm Reference
- **Upstream**: <https://github.com/tikv/raft-rs> (TiKV / PingCAP; derived from etcd Raft)
- **License**: Apache-2.0
- **Note**: Burnish's pure-Zig Multi-Raft consensus core (`src/product/consensus/`) is a clean-room Zig implementation informed by Raft / `raft-rs` state-machine design and test invariants.

## 5. OpenSSL 3 (`libssl`, `libcrypto`)
- **Upstream**: <https://www.openssl.org/>
- **License**: Apache-2.0
- **Usage**: System-linked by Burnish native server, TLS client SDK, and `burnish-http` gateway.
