//! Common authenticated wire framing, independent of any product operation.
//! Transport authentication is provided by peer HMAC-SHA256; the wire header
//! uses hardware CRC32C (`BRWIRE02`, 52 B) for fast framing integrity without
//! redundant 2x SHA-256 passes.
const std = @import("std");
const checksum = @import("../journal/wal.zig").checksum;
pub const header_bytes = 52;
pub const Header = struct { body_bytes: usize, family: u16, sequence: u64, epoch: [16]u8, body_crc: u32, header_crc: u32 };
pub const Packet = struct { family: u16, sequence: u64, epoch: [16]u8, body: []const u8 };
pub fn header(bytes: []const u8, credit: usize) !Header {
    if (bytes.len != header_bytes or !std.mem.eql(u8, bytes[0..8], "BRWIRE02") or std.mem.readInt(u16, bytes[8..10], .little) != 2 or checksum(bytes[0..48]) != std.mem.readInt(u32, bytes[48..52], .little)) return error.InvalidFrame;
    const family = std.mem.readInt(u16, bytes[10..12], .little);
    if (family < 1 or family > 8) return error.InvalidFrame;
    const n = std.math.cast(usize, std.mem.readInt(u64, bytes[12..20], .little)) orelse return error.RecordTooLarge;
    if (credit < header_bytes or n > credit - header_bytes) return error.RecordTooLarge;
    return .{ .body_bytes = n, .family = family, .sequence = std.mem.readInt(u64, bytes[20..28], .little), .epoch = bytes[28..44].*, .body_crc = std.mem.readInt(u32, bytes[44..48], .little), .header_crc = std.mem.readInt(u32, bytes[48..52], .little) };
}
pub fn verify(bytes: []const u8, proof: Header) !Packet {
    if (bytes.len < header_bytes or bytes.len - header_bytes != proof.body_bytes or std.mem.readInt(u32, bytes[48..52], .little) != proof.header_crc or checksum(bytes[header_bytes..]) != proof.body_crc) return error.InvalidFrame;
    return .{ .family = proof.family, .sequence = proof.sequence, .epoch = proof.epoch, .body = bytes[header_bytes..] };
}
pub fn encode(a: std.mem.Allocator, family: u16, body: []const u8, sequence: u64, epoch: [16]u8) ![]u8 {
    if (family < 1 or family > 8) return error.InvalidFrame;
    const bytes = try a.alloc(u8, try std.math.add(usize, header_bytes, body.len));
    @memcpy(bytes[header_bytes..], body);
    try finishHeader(bytes, family, sequence, epoch);
    return bytes;
}
/// Body already occupies the final frame. No allocation or second body copy.
pub fn finishHeader(bytes: []u8, family: u16, sequence: u64, epoch: [16]u8) !void {
    if (family < 1 or family > 8 or bytes.len < header_bytes) return error.InvalidFrame;
    const body = bytes[header_bytes..];
    @memcpy(bytes[0..8], "BRWIRE02");
    std.mem.writeInt(u16, bytes[8..10], 2, .little);
    std.mem.writeInt(u16, bytes[10..12], family, .little);
    std.mem.writeInt(u64, bytes[12..20], body.len, .little);
    std.mem.writeInt(u64, bytes[20..28], sequence, .little);
    @memcpy(bytes[28..44], &epoch);
    std.mem.writeInt(u32, bytes[44..48], checksum(body), .little);
    std.mem.writeInt(u32, bytes[48..52], checksum(bytes[0..48]), .little);
}
