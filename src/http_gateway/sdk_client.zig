//! Single MIT SDK facade import shared by standalone `burnish-http` (`burnish_client`
//! module) and in-process `burnish serve` (where the root exposes `burnish_client_sdk`).
const mod = @import("burnish_client");
pub const sdk = if (@hasDecl(mod, "burnish_client_sdk")) mod.burnish_client_sdk else mod;
