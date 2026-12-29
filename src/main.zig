//! Executable module root; command handling belongs to cli/.
pub const main = @import("cli/app.zig").main;

/// Shared foreground host used by executable embeddings with runtime providers.
pub const server_host = @import("cli/serve.zig");

/// Single-reference MIT SDK bridge for embedded `http_gateway` (`src/http_gateway/sdk_client.zig`).
pub const burnish_client_sdk = @import("client.zig");
