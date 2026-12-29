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
