const std = @import("std");
const state = @import("stream.zig");
const frame = @import("frame.zig");
fn send(stream: *state.Stream, direction: state.Direction, kind: frame.Kind, payload: u32) !void {
    try stream.accept(direction, try stream.next(direction, kind, payload));
}
test "independent multiplexed streams stay isolated and stay open through cancel until late terminal" {
    var first = try state.Stream.init(1, 4, 8, 4);
    var second = try state.Stream.init(2, 2, 8, 2);
    try send(&first, .client, .open, 30);
    try send(&first, .client, .input, 4);
    try send(&first, .client, .finish_input, 0);
    try send(&second, .client, .open, 30);
    try send(&second, .client, .input, 2);
    try send(&second, .client, .finish_input, 0);
    // Second response wins the race. Completion of one stream has no effect
    // on the other's sequence or reservation.
    try send(&second, .server, .result, 8);
    try send(&second, .server, .end, 20);
    try std.testing.expect(second.wireClosed());
    try std.testing.expect(!first.wireClosed());
    try send(&first, .client, .cancel, 8);
    try std.testing.expect(!first.wireClosed());
    // Deadline notified the caller, but late bytes still drain cleanly through terminal End.
    try send(&first, .server, .result, 8);
    try send(&first, .server, .end, 20);
    try std.testing.expect(first.wireClosed());
}
test "native stream reservation does not make duplicate credit or early end release safe" {
    var stream = try state.Stream.init(1, 4, 8, null);
    try send(&stream, .client, .open, 30);
    try std.testing.expectError(error.InvalidStreamState, send(&stream, .client, .input, 1));
    try send(&stream, .server, .ready, 14);
    try stream.grantInput(4);
    try std.testing.expectError(error.CreditExceeded, stream.grantInput(1));
    try send(&stream, .client, .input, 2);
    try std.testing.expectError(error.InvalidStreamState, send(&stream, .client, .finish_input, 0));
    // Server may reject incomplete input; its End alone cannot reclaim the
    // receiving descriptor while the client can still send its queued prefix.
    try send(&stream, .server, .end, 20);
    try std.testing.expect(!stream.wireClosed());
    try send(&stream, .client, .input_closed, 0);
    try std.testing.expect(stream.wireClosed());
    try std.testing.expectError(error.InvalidStreamState, send(&stream, .client, .input, 1));
    stream.client_sequence = std.math.maxInt(u32);
    try std.testing.expectEqual(std.math.maxInt(u32), (try stream.next(.client, .cancel, 8)).sequence);
    stream.client_sequence += 1;
    try std.testing.expectError(error.SequenceExhausted, stream.next(.client, .cancel, 8));
}
