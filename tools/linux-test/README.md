# Burnish Isolated Local Linux Verification Harness (`ZS-300`)

One-command Linux kernel verification from macOS Apple Silicon without touching the Vikunja board VM (`colima-hindsight`) or changing the host's default Docker context.

## Isolation Contract
- Dedicated Colima profile: `burnish-linux` (started with `--activate=false`, 4 vCPU / 6 GiB RAM / 30 GiB disk, `aarch64`).
- Explicit Docker context: `colima-burnish-linux` (`colima-hindsight` and `default` context are strictly forbidden from modification).
- Cache & output isolation: `/workspace/.zig-cache`, `/workspace/zig-out`, and `/zig-global-cache` are shadowed by Linux-native ext4 Docker named volumes (`burnish-linux-local-cache`, `burnish-linux-out`, `burnish-linux-global-cache`). Containers run with `--ulimit core=0` and `PYTHONDONTWRITEBYTECODE=1` so macOS `.zig-cache/`, `zig-out/`, and the repo tree are never polluted by ELF core dumps or Linux `.pyc` files.
- Supply-chain verification: pinned Zig `0.17.1` verified via `minisign` against Zig's official release public key, signed `file:` trusted comment binding, and post-extraction `zig version` assertion; Node.js `22.17.0` verified via SHA-256.

## Usage
```sh
# Build image + run full Linux verification (Core, client, product, CLI, bindings, x86_64 cross-compile)
node tools/linux-test/run.mjs --build-image --suite all

# Individual suites
node tools/linux-test/run.mjs --suite core
node tools/linux-test/run.mjs --suite product
node tools/linux-test/run.mjs --suite client
node tools/linux-test/run.mjs --suite bindings
node tools/linux-test/run.mjs --suite x86_64-check

# Filtered test or arbitrary Linux command (add --net-admin for tc/iptables Chaos tests)
node tools/linux-test/run.mjs --suite product --test-filter "LANG-1"
node tools/linux-test/run.mjs --net-admin --exec "tc -V && iptables --version"

# Reclaim 6 GiB RAM back to macOS when finished (recommended before Fair 2.00 GiB benchmarks)
node tools/linux-test/run.mjs --stop-vm
```

## Verification Scope vs. Bare-Metal / CI Boundary

| Scope | Local macOS `aarch64` Linux VM (`tools/linux-test`) | Separate `x86_64` Linux CI / Bare-Metal Required |
|---|---|---|
| Linux kernel syscalls (`epoll`, `eventfd`, `fsync` + `O_PATH`-safe dir sync, `madvise`, `SIGPIPE`, `ru_maxrss` KiB) | **Verified natively** | Confirmed in CI |
| Unfiltered `test`, `test-product`, `test-client`, `test-http`, `test-c-client`, Python/TS bindings, `.so` dynamic plugins | **Verified natively** (`aarch64-linux-gnu`) | Confirmed on `x86_64-linux-gnu` |
| `x86_64-linux-gnu` compilation (`burnish`, `burnish-http`, `libburnish_client.so`, `zstd` amd64 ASM) | **Cross-compile verified** via `libssl-dev:amd64` | Native runtime execution |
| Multi-node `tc`/`iptables` Linux network Chaos | **Verified** via `--net-admin` | Independent multi-host failure domains |
| Native `x86_64` SHA-NI / `zstd` amd64 ASM throughput & physical NVMe `ext4`/`xfs` `fsync` latency | **Out of scope** (virtualized ARM64 VM) | **Required in `ZS-299` bare-metal / CI runner** |
