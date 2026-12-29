# Licensing (`MIT` + `PolyForm-Shield-1.0.0`)

Required Notice: Copyright (c) 2026 Burnish / Wimble Authors
Licensor Line of Business: distributed search, multi-hop relational join, and vector database engines and managed database services.

## Plain-English Summary

This repository separates the **Burnish** client SDK / protocol / plugin ecosystem (`MIT`) from the **Burnish** distributed server & console (`PolyForm-Shield-1.0.0`). The underlying pure-Zig **Wimble** search kernel is developed as a separate MIT-licensed repository (<https://github.com/tiger3p/wimble>) and consumed as a Zig package dependency.

- **Allowed 100% Free**:
  - Using **Wimble** (`tiger3p/wimble`) and **Burnish** client SDKs / C ABI / bindings / tokenizer plugins (`MIT`) in any open-source or commercial project without restriction.
  - Deploying and running **Burnish** (`src/product/`, `src/cli/`, `src/http_gateway/`, `ui/`) internally or as the search/database backend powering your own applications, websites, SaaS products, or enterprise services — at any scale, for free.
- **Not Permitted (without a separate commercial license)**:
  - Offering **Burnish** as a hosted/managed database or search service (DBaaS / Search-as-a-Service) where customers directly provision or consume the engine as a managed product.
  - Packaging or selling **Burnish** as a competing search, relational-join, or vector database engine or appliance.

### Licensor Line of Business (`PolyForm-Shield-1.0.0`)

Licensor Line of Business: distributed search, multi-hop relational join, and vector database engines and managed database services.

For purposes of the [PolyForm Shield License 1.0.0](LICENSES/PolyForm-Shield-1.0.0.txt), the Licensor's line of business is **distributed search, multi-hop relational join, and vector database engines and managed database services**.

---

## Directory-to-License Mapping

| License | Scope | Purpose |
| --- | --- | --- |
| **[MIT](LICENSES/MIT.txt)** | `src/runtime/`, `src/protocol/`, `src/net/`, `src/sdk/`, `src/client.zig`, `src/c_client/`, `include/`, `bindings/`, `plugins/bmo-ko/` | Native wire protocol, SDKs, C ABI, language bindings, and external tokenizer plugin glue |
| **[PolyForm-Shield-1.0.0](LICENSES/PolyForm-Shield-1.0.0.txt)** | `src/product/`, `src/cli/`, `src/http_gateway/`, `ui/` | Source-available Burnish distributed Multi-Raft cluster server, CLI, HTTP gateway, and Admin Console |
| **External / Third-Party** | `wimble` (`tiger3p/wimble`, MIT), `bmo-ko` (`tiger3p/bmo-ko`, Apache-2.0), `zstd` (BSD-3-Clause), OpenSSL 3 (Apache-2.0) | See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) |

The boundary between `MIT` components and `PolyForm-Shield-1.0.0` server components is enforced automatically by `src/product/architecture_guard_test.zig`: no `MIT` module may import `src/product/`, `src/cli/`, or `src/http_gateway/`.
