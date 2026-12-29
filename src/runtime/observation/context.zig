//! Diagnostic correlation only. Never participates in authorization, mutation
//! identity, source digests or durable journal records.
const std = @import("std");
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const W3cTraceParent = struct {
    trace_id: [16]u8,
    span_id: u64,
    sampled: bool,
};

fn lcHexNibble(ch: u8) ?u4 {
    return switch (ch) {
        '0'...'9' => @intCast(ch - '0'),
        'a'...'f' => @intCast(ch - 'a' + 10),
        else => null,
    };
}

fn anyHexNibble(ch: u8) ?u4 {
    return switch (ch) {
        '0'...'9' => @intCast(ch - '0'),
        'a'...'f' => @intCast(ch - 'a' + 10),
        'A'...'F' => @intCast(ch - 'A' + 10),
        else => null,
    };
}

fn decodeLowerHexFixed(comptime N: usize, slice: []const u8) ?[N]u8 {
    if (slice.len != N * 2) return null;
    var out: [N]u8 = undefined;
    for (0..N) |i| {
        const hi = lcHexNibble(slice[i * 2]) orelse return null;
        const lo = lcHexNibble(slice[i * 2 + 1]) orelse return null;
        out[i] = (@as(u8, hi) << 4) | @as(u8, lo);
    }
    return out;
}

fn decodeAnyHexFixed(comptime N: usize, slice: []const u8) ?[N]u8 {
    if (slice.len != N * 2) return null;
    var out: [N]u8 = undefined;
    for (0..N) |i| {
        const hi = anyHexNibble(slice[i * 2]) orelse return null;
        const lo = anyHexNibble(slice[i * 2 + 1]) orelse return null;
        out[i] = (@as(u8, hi) << 4) | @as(u8, lo);
    }
    return out;
}

pub fn encodeLowerHex(dst: []u8, src: []const u8) []const u8 {
    const lut = "0123456789abcdef";
    for (src, 0..) |b, i| {
        dst[i * 2] = lut[b >> 4];
        dst[i * 2 + 1] = lut[b & 0x0f];
    }
    return dst[0 .. src.len * 2];
}

pub fn isAllZero(bytes: []const u8) bool {
    var acc: u8 = 0;
    for (bytes) |b| acc |= b;
    return acc == 0;
}

/// Strict W3C Trace Context Level 1 `traceparent` parser (`00-<32lc-hex>-<16lc-hex>-<2lc-hex>`, 55 chars,
/// plus §4.3 future-version `01..fe` prefix tolerance).
/// Rejects uppercase hex, version `ff`, trailing bytes on version `00`, and all-zero `trace-id` / `parent-id`.
/// Per W3C §3.2, callers receiving `null` MUST generate a fresh trace rather than failing the request.
pub fn parseW3cTraceParent(raw_in: []const u8) ?W3cTraceParent {
    const raw = std.mem.trim(u8, raw_in, " \t");
    if (raw.len < 55) return null;
    const ver = decodeLowerHexFixed(1, raw[0..2]) orelse return null;
    if (ver[0] == 0xff) return null;
    if (ver[0] == 0x00 and raw.len != 55) return null;
    if (raw.len > 55 and raw[55] != '-') return null;
    if (raw[2] != '-' or raw[35] != '-' or raw[52] != '-') return null;
    const trace_id = decodeLowerHexFixed(16, raw[3..35]) orelse return null;
    if (isAllZero(&trace_id)) return null;
    const span_bytes = decodeLowerHexFixed(8, raw[36..52]) orelse return null;
    const span_id = std.mem.readInt(u64, &span_bytes, .big);
    if (span_id == 0) return null;
    const flags_bytes = decodeLowerHexFixed(1, raw[53..55]) orelse return null;
    return .{
        .trace_id = trace_id,
        .span_id = span_id,
        .sampled = (flags_bytes[0] & 0x01) != 0,
    };
}

/// Encodes `request_id` into the 16-byte `origin_boot` diagnostic correlation slot:
/// - 32-char hex `request_id` (such as auto-generated gateway IDs) decodes losslessly to 16 bytes!
/// - Arbitrary ASCII `X-Request-Id` hashes injectively via domain-separated SHA-256 (`[0..16]`, non-zero).
pub fn packRequestCorrelation(request_id: []const u8) [16]u8 {
    if (request_id.len == 0) return @splat(0);
    if (decodeAnyHexFixed(16, request_id)) |exact| {
        if (!isAllZero(&exact)) return exact;
    }
    var h = Sha256.init(.{});
    h.update("burnish-req-corr-v1\x00");
    h.update(request_id);
    var digest: [32]u8 = undefined;
    h.final(&digest);
    var out = digest[0..16].*;
    if (isAllZero(&out)) out[0] = 1;
    return out;
}

pub const Context = struct {
    pub const encoded_bytes = 41;
    trace_id: [16]u8,
    origin_boot: [16]u8,
    span_id: u64,
    selected: bool = true,
    cpu: bool = false,

    pub fn encode(self: Context) [encoded_bytes]u8 {
        var out: [encoded_bytes]u8 = undefined;
        out[0..16].* = self.trace_id;
        out[16..32].* = self.origin_boot;
        std.mem.writeInt(u64, out[32..40], self.span_id, .little);
        out[40] = @as(u8, @intFromBool(self.selected)) | (@as(u8, @intFromBool(self.cpu)) << 1);
        return out;
    }

    pub fn decode(bytes: []const u8) !Context {
        if (bytes.len != encoded_bytes or bytes[40] & ~@as(u8, 3) != 0) return error.InvalidObservationContext;
        return .{
            .trace_id = bytes[0..16].*,
            .origin_boot = bytes[16..32].*,
            .span_id = std.mem.readInt(u64, bytes[32..40], .little),
            .selected = bytes[40] & 1 != 0,
            .cpu = bytes[40] & 2 != 0,
        };
    }

    /// Build a 41-byte wire-compatible `Context` from HTTP `traceparent` + `X-Request-Id`,
    /// falling back to a fresh non-zero W3C trace/span derived from `(seed, seq)` if omitted/invalid.
    pub fn fromHttpHeaders(traceparent_hdr: ?[]const u8, request_id: []const u8, seed: [32]u8, seq: u64) Context {
        const corr = packRequestCorrelation(request_id);
        if (traceparent_hdr) |tp_raw| {
            if (parseW3cTraceParent(tp_raw)) |tp| {
                return .{
                    .trace_id = tp.trace_id,
                    .origin_boot = corr,
                    .span_id = tp.span_id,
                    .selected = tp.sampled,
                    .cpu = false,
                };
            }
        }
        var h = Sha256.init(.{});
        h.update("burnish-w3c-trace-v1\x00");
        h.update(&seed);
        var seq_le: [8]u8 = undefined;
        std.mem.writeInt(u64, &seq_le, seq, .little);
        h.update(&seq_le);
        var digest: [32]u8 = undefined;
        h.final(&digest);
        var tid = digest[0..16].*;
        if (isAllZero(&tid)) tid[0] = 1;
        var sid = std.mem.readInt(u64, digest[16..24], .big);
        if (sid == 0) sid = 1;
        return .{
            .trace_id = tid,
            .origin_boot = corr,
            .span_id = sid,
            .selected = true,
            .cpu = false,
        };
    }

    pub fn traceIdHex(self: Context, out: *[32]u8) []const u8 {
        return encodeLowerHex(out, &self.trace_id);
    }

    pub fn spanIdHex(self: Context, out: *[16]u8) []const u8 {
        var be: [8]u8 = undefined;
        std.mem.writeInt(u64, &be, self.span_id, .big);
        return encodeLowerHex(out, &be);
    }

    pub fn correlationHex(self: Context, out: *[32]u8) ?[]const u8 {
        if (isAllZero(&self.origin_boot)) return null;
        return encodeLowerHex(out, &self.origin_boot);
    }

    pub fn formatTraceParent(self: Context, out: *[55]u8) []const u8 {
        out[0] = '0';
        out[1] = '0';
        out[2] = '-';
        _ = encodeLowerHex(out[3..35], &self.trace_id);
        out[35] = '-';
        var span_be: [8]u8 = undefined;
        std.mem.writeInt(u64, &span_be, self.span_id, .big);
        _ = encodeLowerHex(out[36..52], &span_be);
        out[52] = '-';
        out[53] = '0';
        out[54] = if (self.selected) '1' else '0';
        return out[0..55];
    }
};

test "observation context is a copied value with bounded wire encoding and W3C traceparent round-trip" {
    const ctx = Context{ .trace_id = @splat(4), .origin_boot = @splat(8), .span_id = 23, .cpu = true };
    var bytes = ctx.encode();
    try std.testing.expectEqualDeep(ctx, try Context.decode(&bytes));
    bytes[40] = 4;
    try std.testing.expectError(error.InvalidObservationContext, Context.decode(&bytes));

    const valid_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    const parsed = parseW3cTraceParent(valid_tp).?;
    try std.testing.expect(parsed.sampled);
    const seed: [32]u8 = @splat(0xab);
    const built = Context.fromHttpHeaders(valid_tp, "0123456789abcdef0123456789abcdef", seed, 1);
    var tp_out: [55]u8 = undefined;
    try std.testing.expectEqualStrings(valid_tp, built.formatTraceParent(&tp_out));
    var corr_out: [32]u8 = undefined;
    try std.testing.expectEqualStrings("0123456789abcdef0123456789abcdef", built.correlationHex(&corr_out).?);

    // Invalid traceparent (all-zero trace-id, uppercase, wrong length) returns null & generates fresh trace.
    try std.testing.expect(parseW3cTraceParent("00-00000000000000000000000000000000-00f067aa0ba902b7-01") == null);
    try std.testing.expect(parseW3cTraceParent("00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01") == null);
    const fallback = Context.fromHttpHeaders("malformed", "custom-req-42", seed, 7);
    try std.testing.expect(!isAllZero(&fallback.trace_id));
    try std.testing.expect(fallback.span_id != 0);
}
