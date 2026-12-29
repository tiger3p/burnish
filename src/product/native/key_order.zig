//! Product identity binding and the pure cost of its immutable native proof.
pub const Order = @import("wimble_kernel").query.frame.tie.PreparedTieOrder;
pub const Binding = struct { field: u16, namespace: []const u8 };
