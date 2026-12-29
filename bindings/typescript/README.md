# Burnish TypeScript Binding (Experimental FFI Adapter)

**Status: Experimental (`private` FFI interface layer, not yet published to npm).**

`burnish_client.ts` defines the typed `Client` wrapper, lease/lifecycle contract, error types
(`OutcomeUnknownError`, `LeakedLeasesError`), and the runtime-agnostic `NativeClientBindings` FFI
interface aligned with `include/burnish_client.h` (`BURNISH_CLIENT_ABI_VERSION = 1`).

Embedders supply a concrete `NativeClientBindings` adapter backed by their JS runtime's native FFI
(`bun:ffi`, `koffi`, or a Node-API addon loading `libburnish_client`). For production use without a
custom native FFI loader, use the HTTP/JSON gateway (`/v1/*`), the Zig native SDK (`burnish_client`),
or the live-E2E-verified Python `ctypes` binding (`bindings/python/`).

## Contract Tests

```sh
node --experimental-strip-types --test bindings/typescript/burnish_client.test.ts
```
