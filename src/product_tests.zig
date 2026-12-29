//! Product root sharing the package's `src/` boundary with Core/runtime/client (used by `live-cluster-bench`).
pub const product = @import("product/root.zig");

/// Single-reference MIT SDK bridge for embedded `http_gateway` (`src/http_gateway/sdk_client.zig`).
pub const burnish_client_sdk = @import("client.zig");

