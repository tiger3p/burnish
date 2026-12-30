# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability (including authentication/RBAC bypass, TLS/mTLS validation issues, memory safety bugs, at-rest encryption weaknesses, or denial-of-service on untrusted requests), please **do not** open a public GitHub issue.

Instead, report it privately via GitHub Security Advisories (`Security` -> `Report a vulnerability`) for this repository.

Please include:
- Affected component (`burnish`, `burnish-http`, `burnish_client`, `ui`, or plugin loader)
- Minimal reproduction steps or test case
- Expected vs. actual behavior
- Zig version, OS, and deployment configuration

We will acknowledge reports promptly and coordinate a fix prior to public disclosure.

## Native Plugin Trust Boundary

Burnish query/reranker plugins (`include/burnish_plugin.h`) and external tokenizer plugins (`include/wimble_tokenizer_plugin.h`) are loaded in-process via `dlopen` for low-latency hot-path execution. Reference counting prevents use-after-free during unload, and ABI versions are checked on load, **but native plugins share the server process address space**: an invalid memory access or crash inside a plugin terminates the host Burnish node. Only load operator-vetted, trusted native plugin binaries.

