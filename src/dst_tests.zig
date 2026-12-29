//! Standalone DST runner root sharing the package's `src/` boundary.
pub const runner = @import("product/dst_runner.zig");
test {
    _ = runner;
}
