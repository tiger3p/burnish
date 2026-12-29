//! Schema-independent identity for public mutation input. JSON syntax is parsed
//! losslessly; only presentation differences are removed, never array ordering.
const std = @import("std");
const A = std.mem.Allocator;
pub const Header = @import("../../protocol/client/types.zig").MutationHeader;
const values = @import("../../protocol/client/value.zig");
pub const PreparedBody = opaque {
    const Data = struct { allocator: A, document: values.Document, references: std.atomic.Value(usize) = .init(1) };
    fn data(self: *const PreparedBody) *Data {
        return @ptrCast(@alignCast(@constCast(self)));
    }
    /// Input is the current native Value encoding. The completed body owns its
    /// immutable bytes/tree through every retained handle.
    pub fn create(a: A, input: []const u8) !*PreparedBody {
        var document = try values.Document.create(a, input, .{ .nodes = input.len, .depth = input.len });
        errdefer document.deinit();
        const d = try a.create(Data);
        d.* = .{ .allocator = a, .document = document };
        return @ptrCast(d);
    }
    pub fn value(self: *const PreparedBody) *const values.Value {
        return &self.data().document.value;
    }
    pub fn destroy(self: *PreparedBody) void {
        const d = self.data();
        if (d.references.fetchSub(1, .acq_rel) != 1) return;
        const a = d.allocator;
        d.document.deinit();
        a.destroy(d);
    }
    pub fn retain(self: *const PreparedBody) !*PreparedBody {
        const d = self.data();
        var current = d.references.load(.acquire);
        while (true) {
            if (current == std.math.maxInt(usize)) return error.TooManyReaders;
            if (d.references.cmpxchgWeak(current, current + 1, .acq_rel, .acquire)) |actual| current = actual else return @constCast(self);
        }
    }
};
pub fn computePrepared(a: A, envelope: Header, body: ?*const PreparedBody) ![32]u8 {
    return @import("../../protocol/client/digest.zig").compute(a, envelope, if (body) |input| input.value() else null);
}
