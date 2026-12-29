//! Pure-Zig AEAD Storage & Backup Envelope (`BREAT001` + `BRBODY02` Block Cipher).
//!
//! Architectural Contract (`ZS-295` ↔ `ZS-297`, `AGENTS.md §1, §3`):
//! - Lives strictly in `src/product/storage/` (`src/core/` stays 100% untouched
//!   with zero encryption or backup awareness and zero C dependencies).
//! - Uses Zig `std.crypto.aead` (`XChaCha20Poly1305` default mode `1`, `Aes256Gcm`
//!   mode `2`) plus `HmacSha256` / `HkdfSha256` key derivation and `BRKEY001`
//!   KEK-wrapped DEK envelopes for fail-closed wrong-key detection & key rotation.
//! - Supports two storage access patterns without RMW clobber or offset drift:
//!   1. `BREAT001`: 64 KiB chunked AEAD file/blob envelope with domain-separated
//!      per-chunk AAD (`("BREAT001", context_tag, key_id, chunk_idx, is_final)`),
//!      preventing chunk reordering, truncation, or cross-file splice attacks.
//!   2. `BRBODY02` block encryption: encrypts/decrypts fixed-offset `BodyStore`
//!      compressed block payloads in place (preserving exact 64-byte headers and
//!      identical `BodyRef` offsets across plaintext, encrypted-at-rest, backup
//!      canonicalization, key rotation, and cross-cluster restore).
const std = @import("std");
const A = std.mem.Allocator;
const XChaCha20Poly1305 = std.crypto.aead.chacha_poly.XChaCha20Poly1305;
const Aes256Gcm = std.crypto.aead.aes_gcm.Aes256Gcm;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;

pub const zseat_magic = "BREAT001";
pub const zseat2_magic = "BREAT002";
pub const zskey_magic = "BRKEY001";
pub const zskeys_magic = "BRKEYS01";
pub const brwal_seg_magic = "BRWALSG1";
pub const zseat_chunk_plain_bytes: usize = 64 * 1024;
pub const zseat_header_bytes: usize = 8 + 1 + 3 + 4 + 24 + 8; // magic(8)+alg(1)+rsv(3)+key_id(4)+base_nonce(24)+plain_len(8) = 48B
pub const zseat2_header_bytes: usize = 64;
pub const zseat2_chunk_overhead_bytes: usize = 32; // chunk_nonce(16) + aead_tag(16)
pub const zseat2_chunk_disk_bytes: usize = zseat2_chunk_overhead_bytes + zseat_chunk_plain_bytes;
pub const zswal_seg_header_bytes: usize = 64;
pub const zswal_entry_overhead_bytes: usize = 32; // entry_salt(16) + aead_tag(16)
pub const zswal_frame_mac_bytes: usize = 16;
pub const aead_tag_bytes: usize = 16;

pub const Algorithm = enum(u8) {
    plaintext = 0,
    xchacha20_poly1305 = 1,
    aes_256_gcm = 2,

    pub fn name(self: Algorithm) []const u8 {
        return switch (self) {
            .plaintext => "plaintext",
            .xchacha20_poly1305 => "xchacha20-poly1305",
            .aes_256_gcm => "aes-256-gcm",
        };
    }
};

pub const ActiveKey = struct {
    algorithm: Algorithm = .xchacha20_poly1305,
    key_id: u24 = 1,
    dek: [32]u8,

    pub fn wipe(self: *ActiveKey) void {
        std.crypto.secureZero(u8, &self.dek);
        self.* = undefined;
    }

    /// Derive a deterministic 256-bit subkey for domain-separated content-addressed backup dedup.
    pub fn deriveSubkey(self: ActiveKey, info: []const u8) [32]u8 {
        var prk = HkdfSha256.extract("burnish-at-rest-hkdf-v1", &self.dek);
        defer std.crypto.secureZero(u8, &prk);
        var out: [32]u8 = undefined;
        HkdfSha256.expand(&out, info, prk);
        return out;
    }

    /// Compute keyed HMAC-SHA256 content identifier (`blob_id`) so encrypted backup
    /// repositories deduplicate identical chunks without leaking plaintext SHA-256 rainbow hashes.
    pub fn hmacBlobId(self: ActiveKey, plain_chunk: []const u8) [32]u8 {
        var id_key = self.deriveSubkey("zs-backup-blob-id-v1");
        defer std.crypto.secureZero(u8, &id_key);
        return hmacBlobIdWithSubkey(id_key, plain_chunk);
    }
};

pub fn hmacBlobIdWithSubkey(id_subkey: [32]u8, plain_chunk: []const u8) [32]u8 {
    var mac: [32]u8 = undefined;
    HmacSha256.create(&mac, plain_chunk, &id_subkey);
    return mac;
}

/// Multi-key ring view supporting active write key (`primary`) plus borrowed historical keys.
/// Components that retain a keyring across scope boundaries (`BodyStore`) clone `historical`
/// into their own mutable buffer and zeroize/free that owned buffer on teardown (zero `@constCast`).
pub const Keyring = struct {
    primary: ActiveKey,
    historical: []const ActiveKey = &.{},

    pub fn findKey(self: Keyring, key_id: u24) ?ActiveKey {
        if (self.primary.key_id == key_id) return self.primary;
        for (self.historical) |hk| {
            if (hk.key_id == key_id) return hk;
        }
        return null;
    }

    pub fn wipe(self: *Keyring) void {
        self.primary.wipe();
        self.historical = &.{};
    }
};

pub fn packCipherMeta(alg: Algorithm, key_id: u24) u32 {
    return @as(u32, @intFromEnum(alg)) | (@as(u32, key_id) << 8);
}

pub fn unpackCipherMeta(meta: u32) error{UnsupportedCipher}!struct { alg: Algorithm, key_id: u24 } {
    const raw_alg: u8 = @truncate(meta & 0xff);
    const alg = std.enums.fromInt(Algorithm, raw_alg) orelse return error.UnsupportedCipher;
    const key_id: u24 = @truncate(meta >> 8);
    return .{ .alg = alg, .key_id = key_id };
}

fn aeadEncryptDetached(
    alg: Algorithm,
    key: [32]u8,
    nonce24: [24]u8,
    aad: []const u8,
    plain: []const u8,
    cipher_out: []u8,
    tag_out: *[16]u8,
) !void {
    std.debug.assert(cipher_out.len == plain.len);
    switch (alg) {
        .plaintext => return error.UnsupportedCipher,
        .xchacha20_poly1305 => XChaCha20Poly1305.encrypt(cipher_out, tag_out, plain, aad, nonce24, key),
        .aes_256_gcm => Aes256Gcm.encrypt(cipher_out, tag_out, plain, aad, nonce24[0..12].*, key),
    }
}

fn aeadDecryptDetached(
    alg: Algorithm,
    key: [32]u8,
    nonce24: [24]u8,
    aad: []const u8,
    cipher: []const u8,
    tag: [16]u8,
    plain_out: []u8,
) error{ AuthenticationFailed, UnsupportedCipher }!void {
    std.debug.assert(plain_out.len == cipher.len);
    switch (alg) {
        .plaintext => return error.UnsupportedCipher,
        .xchacha20_poly1305 => XChaCha20Poly1305.decrypt(plain_out, cipher, tag, aad, nonce24, key) catch return error.AuthenticationFailed,
        .aes_256_gcm => Aes256Gcm.decrypt(plain_out, cipher, tag, aad, nonce24[0..12].*, key) catch return error.AuthenticationFailed,
    }
}

/// Derive per-chunk nonce by XORing big-endian `chunk_idx` into the trailing 8 bytes of `base_nonce`.
fn chunkNonce(base_nonce: [24]u8, alg: Algorithm, chunk_idx: u64) [24]u8 {
    var out = base_nonce;
    var idx_be: [8]u8 = undefined;
    std.mem.writeInt(u64, &idx_be, chunk_idx, .big);
    if (alg == .aes_256_gcm) {
        for (0..8) |i| out[4 + i] ^= idx_be[i];
    } else {
        for (0..8) |i| out[16 + i] ^= idx_be[i];
    }
    return out;
}

fn formatZseatAad(
    out: *[64]u8,
    alg: Algorithm,
    key_id: u24,
    context_tag: [16]u8,
    chunk_idx: u64,
    is_final: bool,
) []const u8 {
    @memcpy(out[0..8], zseat_magic);
    out[8] = @intFromEnum(alg);
    out[9] = @intFromBool(is_final);
    out[10] = 0;
    out[11] = 0;
    std.mem.writeInt(u32, out[12..16], key_id, .little);
    @memcpy(out[16..32], &context_tag);
    std.mem.writeInt(u64, out[32..40], chunk_idx, .little);
    return out[0..40];
}

pub fn hashContextTag(label: []const u8, extra: []const u8) [16]u8 {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update("zseat-ctx-v1\x00");
    h.update(label);
    h.update("\x00");
    h.update(extra);
    var d: [32]u8 = undefined;
    h.final(&d);
    return d[0..16].*;
}

/// Encrypt `plain` into a self-contained `BREAT001` chunked AEAD buffer using a fresh CSPRNG `base_nonce`.
pub fn encryptZseatRandomAlloc(
    a: A,
    io: std.Io,
    key: ActiveKey,
    context_tag: [16]u8,
    plain: []const u8,
) ![]u8 {
    var nonce: [24]u8 = @splat(0);
    if (key.algorithm == .aes_256_gcm) {
        try io.randomSecure(nonce[0..12]);
    } else {
        try io.randomSecure(&nonce);
    }
    return encryptZseatWithNonceAlloc(a, key, nonce, context_tag, plain);
}

/// Compute `BREAT001` chunk count for `plain_len` bytes (`>= 1`, even for 0-byte plaintexts).
pub fn zseatChunkCount(plain_len: u64) u64 {
    return if (plain_len == 0) 1 else ((plain_len - 1) / zseat_chunk_plain_bytes) + 1;
}

pub fn zseatEncodedLen(plain_len: u64) error{CorruptEncryptedEnvelope}!u64 {
    const num_chunks = zseatChunkCount(plain_len);
    const tags_bytes = std.math.mul(u64, num_chunks, aead_tag_bytes) catch return error.CorruptEncryptedEnvelope;
    const body_bytes = std.math.add(u64, plain_len, tags_bytes) catch return error.CorruptEncryptedEnvelope;
    return std.math.add(u64, zseat_header_bytes, body_bytes) catch return error.CorruptEncryptedEnvelope;
}

/// Streaming 64 KiB chunked `BREAT001` deterministic blob writer (`ZS-318`).
/// Derives a unique per-blob subkey and synthetic nonce via HKDF(`repo_key.dek`, `blob_id`)
/// while holding only `<= 128 KiB` of scratch RAM regardless of blob size, and verifies the
/// keyed `HMAC-SHA256` content identifier (`blob_id`) incrementally before `finish()` succeeds.
pub const DeterministicBlobStreamWriter = struct {
    allocator: A,
    io: std.Io,
    file: std.Io.File,
    subkey: ActiveKey,
    base_nonce: [24]u8,
    ctx_tag: [16]u8,
    hmac: HmacSha256,
    expected_plain_len: u64,
    written_plain: u64 = 0,
    file_pos: u64 = zseat_header_bytes,
    chunk_idx: u64 = 0,
    num_chunks: u64,
    pending: []u8,
    pending_len: usize = 0,
    cipher_scratch: []u8,

    pub fn init(
        a: A,
        io: std.Io,
        file: std.Io.File,
        repo_key: ActiveKey,
        blob_id: [32]u8,
        expected_plain_len: u64,
    ) !DeterministicBlobStreamWriter {
        if (repo_key.algorithm == .plaintext) return error.UnsupportedCipher;
        _ = try zseatEncodedLen(expected_plain_len);

        var prk = HkdfSha256.extract("zs-bck-det-blob-v1", &repo_key.dek);
        defer std.crypto.secureZero(u8, &prk);
        var material: [56]u8 = undefined;
        defer std.crypto.secureZero(u8, &material);
        HkdfSha256.expand(&material, &blob_id, prk);

        var subkey = ActiveKey{
            .algorithm = repo_key.algorithm,
            .key_id = repo_key.key_id,
            .dek = material[0..32].*,
        };
        errdefer subkey.wipe();
        var base_nonce: [24]u8 = material[32..56].*;
        errdefer std.crypto.secureZero(u8, &base_nonce);
        if (subkey.algorithm == .aes_256_gcm) @memset(base_nonce[12..24], 0);
        const ctx_tag = hashContextTag("BRBCK001-BLOB", &blob_id);

        var id_key = repo_key.deriveSubkey("zs-backup-blob-id-v1");
        defer std.crypto.secureZero(u8, &id_key);
        var hmac = HmacSha256.init(&id_key);
        errdefer std.crypto.secureZero(u8, std.mem.asBytes(&hmac));

        const pending = try a.alloc(u8, zseat_chunk_plain_bytes);
        errdefer a.free(pending);
        const cipher_scratch = try a.alloc(u8, zseat_chunk_plain_bytes + aead_tag_bytes);
        errdefer a.free(cipher_scratch);

        var hdr: [zseat_header_bytes]u8 = undefined;
        @memcpy(hdr[0..8], zseat_magic);
        hdr[8] = @intFromEnum(subkey.algorithm);
        hdr[9] = 0;
        hdr[10] = 0;
        hdr[11] = 0;
        std.mem.writeInt(u32, hdr[12..16], subkey.key_id, .little);
        @memcpy(hdr[16..40], &base_nonce);
        std.mem.writeInt(u64, hdr[40..48], expected_plain_len, .little);
        try file.writePositionalAll(io, &hdr, 0);

        const num_chunks = zseatChunkCount(expected_plain_len);

        return .{
            .allocator = a,
            .io = io,
            .file = file,
            .subkey = subkey,
            .base_nonce = base_nonce,
            .ctx_tag = ctx_tag,
            .hmac = hmac,
            .expected_plain_len = expected_plain_len,
            .num_chunks = num_chunks,
            .pending = pending,
            .cipher_scratch = cipher_scratch,
        };
    }

    pub fn deinit(self: *DeterministicBlobStreamWriter) void {
        self.subkey.wipe();
        std.crypto.secureZero(u8, &self.base_nonce);
        std.crypto.secureZero(u8, std.mem.asBytes(&self.hmac));
        std.crypto.secureZero(u8, self.pending);
        self.allocator.free(self.pending);
        self.allocator.free(self.cipher_scratch);
        self.* = undefined;
    }

    fn flushChunk(self: *DeterministicBlobStreamWriter, plain_slice: []const u8) !void {
        if (self.chunk_idx >= self.num_chunks) return error.CorruptEncryptedEnvelope;
        const is_final = (self.chunk_idx + 1 == self.num_chunks);
        var aad_buf: [64]u8 = undefined;
        const aad = formatZseatAad(&aad_buf, self.subkey.algorithm, self.subkey.key_id, self.ctx_tag, self.chunk_idx, is_final);
        const cnonce = chunkNonce(self.base_nonce, self.subkey.algorithm, self.chunk_idx);

        const c_dst = self.cipher_scratch[0..plain_slice.len];
        const tag_dst: *[16]u8 = self.cipher_scratch[plain_slice.len..][0..16];
        try aeadEncryptDetached(self.subkey.algorithm, self.subkey.dek, cnonce, aad, plain_slice, c_dst, tag_dst);
        const wire_len = plain_slice.len + aead_tag_bytes;
        try self.file.writePositionalAll(self.io, self.cipher_scratch[0..wire_len], self.file_pos);
        self.file_pos += wire_len;
        self.chunk_idx += 1;
    }

    pub fn write(self: *DeterministicBlobStreamWriter, plain_slice: []const u8) !void {
        if (plain_slice.len > self.expected_plain_len - self.written_plain) {
            return error.CorruptEncryptedEnvelope;
        }
        if (plain_slice.len == 0) return;
        self.hmac.update(plain_slice);
        self.written_plain += plain_slice.len;

        var rem = plain_slice;
        if (self.pending_len > 0) {
            const need = zseat_chunk_plain_bytes - self.pending_len;
            const take = @min(need, rem.len);
            @memcpy(self.pending[self.pending_len .. self.pending_len + take], rem[0..take]);
            self.pending_len += take;
            rem = rem[take..];
            if (self.pending_len == zseat_chunk_plain_bytes) {
                try self.flushChunk(self.pending[0..zseat_chunk_plain_bytes]);
                self.pending_len = 0;
            }
        }
        while (rem.len >= zseat_chunk_plain_bytes) {
            try self.flushChunk(rem[0..zseat_chunk_plain_bytes]);
            rem = rem[zseat_chunk_plain_bytes..];
        }
        if (rem.len > 0) {
            @memcpy(self.pending[0..rem.len], rem);
            self.pending_len = rem.len;
        }
    }

    /// Flushes any trailing chunk (including the empty final chunk when `expected_plain_len == 0`)
    /// and verifies the incremental HMAC digest matches `expected_blob_id`. Returns total disk bytes written.
    pub fn finish(self: *DeterministicBlobStreamWriter, expected_blob_id: [32]u8) !u64 {
        if (self.written_plain != self.expected_plain_len) return error.CorruptEncryptedEnvelope;
        if (self.pending_len > 0 or self.chunk_idx < self.num_chunks) {
            try self.flushChunk(self.pending[0..self.pending_len]);
            self.pending_len = 0;
        }
        if (self.chunk_idx != self.num_chunks) return error.CorruptEncryptedEnvelope;
        var actual_id: [32]u8 = undefined;
        self.hmac.final(&actual_id);
        if (!std.crypto.timing_safe.eql([32]u8, actual_id, expected_blob_id)) {
            return error.CorruptEncryptedEnvelope;
        }
        return self.file_pos;
    }
};

/// Streaming 64 KiB chunked `BREAT001` writer for arbitrary-size files (`shard.ckpt`, `ZS-355`).
/// Holds `<= 128 KiB` scratch RAM regardless of file size (>512 MiB / >4 GiB supported),
/// uses a fresh CSPRNG `base_nonce`, and writes the 48-byte `BREAT001` header with final
/// `plain_len: u64` at offset `0` in `finish()` (100% wire-compatible with `encryptZseatRandomAlloc`).
pub const ZseatStreamWriter = struct {
    allocator: A,
    io: std.Io,
    file: std.Io.File,
    key: ActiveKey,
    base_nonce: [24]u8,
    ctx_tag: [16]u8,
    written_plain: u64 = 0,
    file_pos: u64 = zseat_header_bytes,
    chunk_idx: u64 = 0,
    pending: []u8,
    pending_len: usize = 0,
    cipher_scratch: []u8,
    finished: bool = false,

    pub fn init(
        a: A,
        io: std.Io,
        file: std.Io.File,
        key: ActiveKey,
        context_tag: [16]u8,
    ) !ZseatStreamWriter {
        if (key.algorithm == .plaintext) return error.UnsupportedCipher;
        var key_copy = key;
        errdefer key_copy.wipe();
        var base_nonce: [24]u8 = @splat(0);
        errdefer std.crypto.secureZero(u8, &base_nonce);
        if (key_copy.algorithm == .aes_256_gcm) {
            try io.randomSecure(base_nonce[0..12]);
        } else {
            try io.randomSecure(&base_nonce);
        }
        const pending = try a.alloc(u8, zseat_chunk_plain_bytes);
        errdefer a.free(pending);
        const cipher_scratch = try a.alloc(u8, zseat_chunk_plain_bytes + aead_tag_bytes);
        errdefer a.free(cipher_scratch);
        return .{
            .allocator = a,
            .io = io,
            .file = file,
            .key = key_copy,
            .base_nonce = base_nonce,
            .ctx_tag = context_tag,
            .pending = pending,
            .cipher_scratch = cipher_scratch,
        };
    }

    pub fn deinit(self: *ZseatStreamWriter) void {
        self.key.wipe();
        std.crypto.secureZero(u8, &self.base_nonce);
        std.crypto.secureZero(u8, self.pending);
        self.allocator.free(self.pending);
        self.allocator.free(self.cipher_scratch);
        self.* = undefined;
    }

    fn flushChunk(self: *ZseatStreamWriter, plain_slice: []const u8, is_final: bool) !void {
        var aad_buf: [64]u8 = undefined;
        const aad = formatZseatAad(&aad_buf, self.key.algorithm, self.key.key_id, self.ctx_tag, self.chunk_idx, is_final);
        const cnonce = chunkNonce(self.base_nonce, self.key.algorithm, self.chunk_idx);
        const c_dst = self.cipher_scratch[0..plain_slice.len];
        const tag_dst: *[16]u8 = self.cipher_scratch[plain_slice.len..][0..16];
        try aeadEncryptDetached(self.key.algorithm, self.key.dek, cnonce, aad, plain_slice, c_dst, tag_dst);
        const wire_len = plain_slice.len + aead_tag_bytes;
        try self.file.writePositionalAll(self.io, self.cipher_scratch[0..wire_len], self.file_pos);
        self.file_pos += wire_len;
        self.chunk_idx += 1;
    }

    pub fn write(self: *ZseatStreamWriter, plain_slice: []const u8) !void {
        if (self.finished) return error.CorruptEncryptedEnvelope;
        if (plain_slice.len == 0) return;
        self.written_plain = std.math.add(u64, self.written_plain, plain_slice.len) catch return error.CorruptEncryptedEnvelope;

        var rem = plain_slice;
        // Defer emitting a full 64 KiB chunk until more bytes arrive so exact-64KiB-multiple
        // streams tag their last chunk `is_final = true` (matching `encryptZseatWithNonceAlloc`).
        if (self.pending_len == zseat_chunk_plain_bytes) {
            try self.flushChunk(self.pending[0..zseat_chunk_plain_bytes], false);
            self.pending_len = 0;
        }
        if (self.pending_len > 0) {
            const need = zseat_chunk_plain_bytes - self.pending_len;
            const take = @min(need, rem.len);
            @memcpy(self.pending[self.pending_len .. self.pending_len + take], rem[0..take]);
            self.pending_len += take;
            rem = rem[take..];
            if (self.pending_len == zseat_chunk_plain_bytes and rem.len > 0) {
                try self.flushChunk(self.pending[0..zseat_chunk_plain_bytes], false);
                self.pending_len = 0;
            }
        }
        while (rem.len > zseat_chunk_plain_bytes) {
            try self.flushChunk(rem[0..zseat_chunk_plain_bytes], false);
            rem = rem[zseat_chunk_plain_bytes..];
        }
        if (rem.len > 0) {
            std.debug.assert(self.pending_len == 0 and rem.len <= zseat_chunk_plain_bytes);
            @memcpy(self.pending[0..rem.len], rem);
            self.pending_len = rem.len;
        }
    }

    pub fn finish(self: *ZseatStreamWriter) !u64 {
        if (self.finished) return error.CorruptEncryptedEnvelope;
        try self.flushChunk(self.pending[0..self.pending_len], true);
        self.pending_len = 0;

        var hdr: [zseat_header_bytes]u8 = undefined;
        @memcpy(hdr[0..8], zseat_magic);
        hdr[8] = @intFromEnum(self.key.algorithm);
        hdr[9] = 0;
        hdr[10] = 0;
        hdr[11] = 0;
        std.mem.writeInt(u32, hdr[12..16], self.key.key_id, .little);
        @memcpy(hdr[16..40], &self.base_nonce);
        std.mem.writeInt(u64, hdr[40..48], self.written_plain, .little);
        try self.file.writePositionalAll(self.io, &hdr, 0);

        const expected_disk = try zseatEncodedLen(self.written_plain);
        if (self.file_pos != expected_disk) return error.CorruptEncryptedEnvelope;
        self.finished = true;
        return self.file_pos;
    }
};

/// Streaming 64 KiB chunked `BREAT001` authenticating reader (`ZS-355`).
/// Supports both random-nonce files (`shard.ckpt`, arbitrary >512 MiB / >4 GiB length)
/// and deterministic content-addressed backup blobs (with incremental `HMAC-SHA256` verification)
/// while holding `<= 128 KiB` of scratch RAM.
pub const ZseatStreamReader = struct {
    allocator: A,
    io: std.Io,
    file: std.Io.File,
    alg: Algorithm,
    key_id: u24,
    dek: [32]u8,
    base_nonce: [24]u8,
    ctx_tag: [16]u8,
    plain_len: u64,
    num_chunks: u64,
    chunk_idx: u64 = 0,
    file_pos: u64 = zseat_header_bytes,
    plain_buf: []u8,
    cipher_buf: []u8,
    buf_pos: usize = 0,
    buf_len: usize = 0,
    note_handle: ?*CipherHandle = null,
    verify_hmac: ?HmacSha256 = null,
    expected_blob_id: [32]u8 = @splat(0),

    fn failNote(handle: ?*CipherHandle, err: anyerror) anyerror {
        if (handle) |h| {
            switch (err) {
                error.PlaintextFileInEncryptedStore => h.noteFailure(.plaintext_in_encrypted_store),
                error.UnknownEncryptionKey => h.noteFailure(.unknown_key_id),
                error.AuthenticationFailed => h.noteFailure(.invalid_key_or_tampered),
                else => h.noteFailure(.corrupt_envelope),
            }
        }
        return err;
    }

    pub fn initRandom(
        a: A,
        io: std.Io,
        file: std.Io.File,
        file_size: u64,
        ring: Keyring,
        context_tag: [16]u8,
        note_handle: ?*CipherHandle,
    ) !ZseatStreamReader {
        if (file_size < zseat_header_bytes) {
            return failNote(note_handle, error.PlaintextFileInEncryptedStore);
        }
        var hdr: [zseat_header_bytes]u8 = undefined;
        if (try file.readPositionalAll(io, &hdr, 0) != hdr.len) {
            return failNote(note_handle, error.CorruptEncryptedEnvelope);
        }
        if (!std.mem.eql(u8, hdr[0..8], zseat_magic)) {
            return failNote(note_handle, error.PlaintextFileInEncryptedStore);
        }
        if (file_size < zseat_header_bytes + aead_tag_bytes) {
            return failNote(note_handle, error.CorruptEncryptedEnvelope);
        }
        const alg = std.enums.fromInt(Algorithm, hdr[8]) orelse return failNote(note_handle, error.UnsupportedCipher);
        if (alg == .plaintext or hdr[9] != 0 or hdr[10] != 0 or hdr[11] != 0) {
            return failNote(note_handle, error.CorruptEncryptedEnvelope);
        }
        const raw_key_id = std.mem.readInt(u32, hdr[12..16], .little);
        if (raw_key_id > std.math.maxInt(u24)) return failNote(note_handle, error.CorruptEncryptedEnvelope);
        const key_id: u24 = @intCast(raw_key_id);
        var key = ring.findKey(key_id) orelse return failNote(note_handle, error.UnknownEncryptionKey);
        defer key.wipe();
        if (key.algorithm != alg) return failNote(note_handle, error.UnsupportedCipher);

        const plain_len_u64 = std.mem.readInt(u64, hdr[40..48], .little);
        const expected_total = zseatEncodedLen(plain_len_u64) catch return failNote(note_handle, error.CorruptEncryptedEnvelope);
        if (file_size != expected_total) return failNote(note_handle, error.CorruptEncryptedEnvelope);

        var dek = key.dek;
        errdefer std.crypto.secureZero(u8, &dek);
        const plain_buf = try a.alloc(u8, zseat_chunk_plain_bytes);
        errdefer a.free(plain_buf);
        const cipher_buf = try a.alloc(u8, zseat_chunk_plain_bytes + aead_tag_bytes);
        errdefer a.free(cipher_buf);

        return .{
            .allocator = a,
            .io = io,
            .file = file,
            .alg = alg,
            .key_id = key_id,
            .dek = dek,
            .base_nonce = hdr[16..40].*,
            .ctx_tag = context_tag,
            .plain_len = plain_len_u64,
            .num_chunks = zseatChunkCount(plain_len_u64),
            .plain_buf = plain_buf,
            .cipher_buf = cipher_buf,
            .note_handle = note_handle,
        };
    }

    pub fn initDeterministicBlob(
        a: A,
        io: std.Io,
        file: std.Io.File,
        file_size: u64,
        ring: Keyring,
        blob_id: [32]u8,
        expected_plain_len: u64,
    ) !ZseatStreamReader {
        if (file_size < zseat_header_bytes + aead_tag_bytes) return error.CorruptEncryptedEnvelope;
        var hdr: [zseat_header_bytes]u8 = undefined;
        if (try file.readPositionalAll(io, &hdr, 0) != hdr.len) return error.CorruptEncryptedEnvelope;
        if (!std.mem.eql(u8, hdr[0..8], zseat_magic)) return error.CorruptEncryptedEnvelope;
        const alg = std.enums.fromInt(Algorithm, hdr[8]) orelse return error.UnsupportedCipher;
        if (alg == .plaintext or hdr[9] != 0 or hdr[10] != 0 or hdr[11] != 0) {
            return error.CorruptEncryptedEnvelope;
        }
        const raw_key_id = std.mem.readInt(u32, hdr[12..16], .little);
        if (raw_key_id > std.math.maxInt(u24)) return error.CorruptEncryptedEnvelope;
        const key_id: u24 = @intCast(raw_key_id);
        var repo_key = ring.findKey(key_id) orelse return error.UnknownEncryptionKey;
        defer repo_key.wipe();
        if (repo_key.algorithm != alg) return error.UnsupportedCipher;

        const plain_len_u64 = std.mem.readInt(u64, hdr[40..48], .little);
        if (plain_len_u64 != expected_plain_len) return error.CorruptEncryptedEnvelope;
        const expected_total = try zseatEncodedLen(plain_len_u64);
        if (file_size != expected_total) return error.CorruptEncryptedEnvelope;

        var prk = HkdfSha256.extract("zs-bck-det-blob-v1", &repo_key.dek);
        defer std.crypto.secureZero(u8, &prk);
        var material: [56]u8 = undefined;
        defer std.crypto.secureZero(u8, &material);
        HkdfSha256.expand(&material, &blob_id, prk);

        var subkey_dek: [32]u8 = material[0..32].*;
        errdefer std.crypto.secureZero(u8, &subkey_dek);
        const ctx_tag = hashContextTag("BRBCK001-BLOB", &blob_id);

        var id_key = repo_key.deriveSubkey("zs-backup-blob-id-v1");
        defer std.crypto.secureZero(u8, &id_key);
        var hmac = HmacSha256.init(&id_key);
        errdefer std.crypto.secureZero(u8, std.mem.asBytes(&hmac));

        const plain_buf = try a.alloc(u8, zseat_chunk_plain_bytes);
        errdefer a.free(plain_buf);
        const cipher_buf = try a.alloc(u8, zseat_chunk_plain_bytes + aead_tag_bytes);
        errdefer a.free(cipher_buf);

        return .{
            .allocator = a,
            .io = io,
            .file = file,
            .alg = alg,
            .key_id = key_id,
            .dek = subkey_dek,
            .base_nonce = hdr[16..40].*,
            .ctx_tag = ctx_tag,
            .plain_len = plain_len_u64,
            .num_chunks = zseatChunkCount(plain_len_u64),
            .plain_buf = plain_buf,
            .cipher_buf = cipher_buf,
            .verify_hmac = hmac,
            .expected_blob_id = blob_id,
        };
    }

    pub fn deinit(self: *ZseatStreamReader) void {
        std.crypto.secureZero(u8, &self.dek);
        std.crypto.secureZero(u8, &self.base_nonce);
        if (self.verify_hmac) |*hm| std.crypto.secureZero(u8, std.mem.asBytes(hm));
        std.crypto.secureZero(u8, self.plain_buf);
        self.allocator.free(self.plain_buf);
        self.allocator.free(self.cipher_buf);
        self.* = undefined;
    }

    fn refillChunk(self: *ZseatStreamReader) !bool {
        if (self.chunk_idx >= self.num_chunks) return false;
        const start_plain = self.chunk_idx * zseat_chunk_plain_bytes;
        const rem_plain = self.plain_len - start_plain;
        const clen: usize = @intCast(@min(rem_plain, zseat_chunk_plain_bytes));
        const wire_len = clen + aead_tag_bytes;
        const is_final = (self.chunk_idx + 1 == self.num_chunks);

        if (try self.file.readPositionalAll(self.io, self.cipher_buf[0..wire_len], self.file_pos) != wire_len) {
            return failNote(self.note_handle, error.CorruptEncryptedEnvelope);
        }
        var aad_buf: [64]u8 = undefined;
        const aad = formatZseatAad(&aad_buf, self.alg, self.key_id, self.ctx_tag, self.chunk_idx, is_final);
        const cnonce = chunkNonce(self.base_nonce, self.alg, self.chunk_idx);
        const tag = self.cipher_buf[clen..][0..16].*;
        aeadDecryptDetached(self.alg, self.dek, cnonce, aad, self.cipher_buf[0..clen], tag, self.plain_buf[0..clen]) catch |err| {
            return failNote(self.note_handle, err);
        };
        if (self.verify_hmac) |*hm| hm.update(self.plain_buf[0..clen]);
        self.file_pos += wire_len;
        self.chunk_idx += 1;
        self.buf_pos = 0;
        self.buf_len = clen;
        return true;
    }

    pub fn read(self: *ZseatStreamReader, dst: []u8) !usize {
        if (dst.len == 0) return 0;
        while (self.buf_pos == self.buf_len) {
            if (!try self.refillChunk()) return 0;
        }
        const avail = self.buf_len - self.buf_pos;
        const take = @min(dst.len, avail);
        @memcpy(dst[0..take], self.plain_buf[self.buf_pos .. self.buf_pos + take]);
        self.buf_pos += take;
        return take;
    }

    pub fn finish(self: *ZseatStreamReader) !void {
        if (self.buf_pos != self.buf_len) return failNote(self.note_handle, error.CorruptEncryptedEnvelope);
        while (self.chunk_idx < self.num_chunks) {
            _ = try self.refillChunk();
            if (self.buf_len != 0) return failNote(self.note_handle, error.CorruptEncryptedEnvelope);
        }
        if (self.verify_hmac) |*hm| {
            var actual_id: [32]u8 = undefined;
            hm.final(&actual_id);
            if (!std.crypto.timing_safe.eql([32]u8, actual_id, self.expected_blob_id)) {
                return failNote(self.note_handle, error.CorruptEncryptedEnvelope);
            }
        }
    }
};

/// Streaming 64 KiB `BREAT001` deterministic blob reader (`ZS-318`).
/// Reads and authenticates chunks directly from `file` into a single `plain` allocation
/// (eliminating the full-file ciphertext buffer), verifying AEAD + keyed `hmacBlobId` against
/// the exact key matching `header.key_id` (preserving historical key rotation support).
pub fn decryptZseatDeterministicBlobFromFileAlloc(
    a: A,
    io: std.Io,
    file: std.Io.File,
    file_size: u64,
    ring: Keyring,
    blob_id: [32]u8,
    expected_plain_len: usize,
) ![]u8 {
    var reader = try ZseatStreamReader.initDeterministicBlob(a, io, file, file_size, ring, blob_id, expected_plain_len);
    defer reader.deinit();
    const out = try a.alloc(u8, expected_plain_len);
    errdefer {
        std.crypto.secureZero(u8, out);
        a.free(out);
    }
    var filled: usize = 0;
    while (filled < out.len) {
        const n = try reader.read(out[filled..]);
        if (n == 0) return error.CorruptEncryptedEnvelope;
        filled += n;
    }
    try reader.finish();
    return out;
}

pub fn encryptZseatWithNonceAlloc(
    a: A,
    key: ActiveKey,
    base_nonce: [24]u8,
    context_tag: [16]u8,
    plain: []const u8,
) ![]u8 {
    if (key.algorithm == .plaintext) return error.UnsupportedCipher;
    const total_len_u64 = try zseatEncodedLen(plain.len);
    const total_len = std.math.cast(usize, total_len_u64) orelse return error.CorruptEncryptedEnvelope;
    const num_chunks: usize = std.math.cast(usize, zseatChunkCount(plain.len)) orelse return error.CorruptEncryptedEnvelope;
    const out = try a.alloc(u8, total_len);
    errdefer a.free(out);

    @memcpy(out[0..8], zseat_magic);
    out[8] = @intFromEnum(key.algorithm);
    out[9] = 0;
    out[10] = 0;
    out[11] = 0;
    std.mem.writeInt(u32, out[12..16], key.key_id, .little);
    @memcpy(out[16..40], &base_nonce);
    std.mem.writeInt(u64, out[40..48], plain.len, .little);

    var dst_pos: usize = zseat_header_bytes;
    var chunk_idx: usize = 0;
    while (chunk_idx < num_chunks) : (chunk_idx += 1) {
        const src_start = chunk_idx * zseat_chunk_plain_bytes;
        const src_end = @min(src_start + zseat_chunk_plain_bytes, plain.len);
        const slice = plain[src_start..src_end];
        const is_final = (chunk_idx + 1 == num_chunks);

        var aad_buf: [64]u8 = undefined;
        const aad = formatZseatAad(&aad_buf, key.algorithm, key.key_id, context_tag, chunk_idx, is_final);
        const cnonce = chunkNonce(base_nonce, key.algorithm, chunk_idx);

        const c_dst = out[dst_pos .. dst_pos + slice.len];
        const tag_dst: *[16]u8 = out[dst_pos + slice.len ..][0..16];
        try aeadEncryptDetached(key.algorithm, key.dek, cnonce, aad, slice, c_dst, tag_dst);
        dst_pos += slice.len + aead_tag_bytes;
    }
    std.debug.assert(dst_pos == total_len);
    return out;
}

pub fn decryptZseatAlloc(
    a: A,
    ring: Keyring,
    context_tag: [16]u8,
    encoded: []const u8,
) ![]u8 {
    if (encoded.len < zseat_header_bytes + aead_tag_bytes) return error.CorruptEncryptedEnvelope;
    if (!std.mem.eql(u8, encoded[0..8], zseat_magic)) return error.CorruptEncryptedEnvelope;
    const alg = std.enums.fromInt(Algorithm, encoded[8]) orelse return error.UnsupportedCipher;
    if (alg == .plaintext or encoded[9] != 0 or encoded[10] != 0 or encoded[11] != 0) {
        return error.CorruptEncryptedEnvelope;
    }
    const raw_key_id = std.mem.readInt(u32, encoded[12..16], .little);
    if (raw_key_id > std.math.maxInt(u24)) return error.CorruptEncryptedEnvelope;
    const key_id: u24 = @intCast(raw_key_id);
    var key = ring.findKey(key_id) orelse return error.UnknownEncryptionKey;
    defer key.wipe();
    if (key.algorithm != alg) return error.UnsupportedCipher;

    const base_nonce = encoded[16..40].*;
    const plain_len_u64 = std.mem.readInt(u64, encoded[40..48], .little);
    const expected_total = try zseatEncodedLen(plain_len_u64);
    if (encoded.len != expected_total) return error.CorruptEncryptedEnvelope;
    const plain_len = std.math.cast(usize, plain_len_u64) orelse return error.CorruptEncryptedEnvelope;
    const num_chunks: usize = std.math.cast(usize, zseatChunkCount(plain_len_u64)) orelse return error.CorruptEncryptedEnvelope;

    const out = try a.alloc(u8, plain_len);
    errdefer {
        std.crypto.secureZero(u8, out);
        a.free(out);
    }

    var src_pos: usize = zseat_header_bytes;
    var chunk_idx: usize = 0;
    while (chunk_idx < num_chunks) : (chunk_idx += 1) {
        const dst_start = chunk_idx * zseat_chunk_plain_bytes;
        const dst_end = @min(dst_start + zseat_chunk_plain_bytes, plain_len);
        const chunk_len = dst_end - dst_start;
        const is_final = (chunk_idx + 1 == num_chunks);

        var aad_buf: [64]u8 = undefined;
        const aad = formatZseatAad(&aad_buf, alg, key_id, context_tag, chunk_idx, is_final);
        const cnonce = chunkNonce(base_nonce, alg, chunk_idx);

        const c_src = encoded[src_pos .. src_pos + chunk_len];
        const tag = encoded[src_pos + chunk_len ..][0..16].*;
        try aeadDecryptDetached(alg, key.dek, cnonce, aad, c_src, tag, out[dst_start..dst_end]);
        src_pos += chunk_len + aead_tag_bytes;
    }
    return out;
}

/// Format AAD for a `BRBODY02` block at `(part_id, block_offset)`.
fn formatBodyBlockAad(out: *[56]u8, header48: *const [48]u8, part_id: u32, block_offset: u32) []const u8 {
    @memcpy(out[0..48], header48);
    std.mem.writeInt(u32, out[48..52], part_id, .little);
    std.mem.writeInt(u32, out[52..56], block_offset, .little);
    return out[0..56];
}

/// Compute 64-bit header key commitment MAC (`header[40..48]`) over `header[0..40] || part_id || block_offset`
/// so `BodyStore.openWithCipher` distinguishes a wrong DEK (`InvalidEncryptionKey`, fail-closed) from an
/// authentic-header torn payload write (`AuthenticationFailed`, safe tail truncate if uncheckpointed).
fn computeBodyBlockHeaderKeyMac(dek: [32]u8, header40: *const [40]u8, part_id: u32, block_offset: u32) [8]u8 {
    var msg: [64]u8 = undefined;
    @memcpy(msg[0..16], "zsbody02-hdr-v1\x00");
    @memcpy(msg[16..56], header40);
    std.mem.writeInt(u32, msg[56..60], part_id, .little);
    std.mem.writeInt(u32, msg[60..64], block_offset, .little);
    var mac: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &mac);
    HmacSha256.create(&mac, &msg, &dek);
    return mac[0..8].*;
}

/// Derive a per-block 256-bit AEAD subkey for `BRBODY02` `Aes256Gcm` from a 128-bit CSPRNG
/// salt (`header[24..40]`) and `(part_id, block_offset)`, eliminating NIST SP 800-38D's 2^32
/// random 96-bit nonce collision limit under a single static DEK (`ZS-367`).
fn deriveBodyBlockSubkey(dek: [32]u8, part_id: u32, block_offset: u32, salt16: [16]u8) [32]u8 {
    var msg: [40]u8 = undefined;
    @memcpy(msg[0..16], "zsbody02-gcm-v2\x00");
    std.mem.writeInt(u32, msg[16..20], part_id, .little);
    std.mem.writeInt(u32, msg[20..24], block_offset, .little);
    @memcpy(msg[24..40], &salt16);
    var subkey: [32]u8 = undefined;
    HmacSha256.create(&subkey, &msg, &dek);
    return subkey;
}

/// Authenticate a 64-byte `BRBODY02` block header against `ring` WITHOUT reading or touching the payload.
/// Fails closed with `PlaintextBlockInEncryptedStore`, `UnknownEncryptionKey`, `UnsupportedCipher`, or `InvalidEncryptionKey`.
pub fn verifyBodyBlockHeader(
    ring: Keyring,
    part_id: u32,
    block_offset: u32,
    header64: *const [64]u8,
) !void {
    const meta = std.mem.readInt(u32, header64[20..24], .little);
    const unpacked = try unpackCipherMeta(meta);
    if (unpacked.alg == .plaintext) return error.PlaintextBlockInEncryptedStore;
    var key = ring.findKey(unpacked.key_id) orelse return error.UnknownEncryptionKey;
    defer key.wipe();
    if (key.algorithm != unpacked.alg) return error.UnsupportedCipher;
    const exp_mac = computeBodyBlockHeaderKeyMac(key.dek, header64[0..40], part_id, block_offset);
    if (!std.crypto.timing_safe.eql([8]u8, exp_mac, header64[40..48].*)) {
        return error.InvalidEncryptionKey;
    }
}

/// Encrypt a `BRBODY02` block in place (`block_buf.len == 64 + payload_len`),
/// populating `cipher_meta [20..24]`, `salt16+hdr_mac [24..48]`, and `aead_tag [48..64]`.
pub fn encryptBodyBlockInPlace(
    io: std.Io,
    key: ActiveKey,
    part_id: u32,
    block_offset: u32,
    block_buf: []u8,
) !void {
    if (key.algorithm == .plaintext) return error.UnsupportedCipher;
    if (block_buf.len < 64) return error.CorruptBodyBlock;
    const meta = packCipherMeta(key.algorithm, key.key_id);
    std.mem.writeInt(u32, block_buf[20..24], meta, .little);
    @memset(block_buf[24..48], 0);
    // Full 128-bit CSPRNG salt for BOTH XChaCha20-Poly1305 (combined with 64-bit keyed
    // hdr_mac for 192-bit nonce) and AES-256-GCM (per-block HKDF/HMAC subkey + zero nonce).
    try io.randomSecure(block_buf[24..40]);
    const hdr_mac = computeBodyBlockHeaderKeyMac(key.dek, block_buf[0..40], part_id, block_offset);
    @memcpy(block_buf[40..48], &hdr_mac);

    var aad_buf: [56]u8 = undefined;
    const aad = formatBodyBlockAad(&aad_buf, block_buf[0..48], part_id, block_offset);
    const payload = block_buf[64..];
    var tag: [16]u8 = undefined;
    if (key.algorithm == .aes_256_gcm) {
        var subkey = deriveBodyBlockSubkey(key.dek, part_id, block_offset, block_buf[24..40].*);
        defer std.crypto.secureZero(u8, &subkey);
        const zero_nonce: [24]u8 = @splat(0);
        try aeadEncryptDetached(.aes_256_gcm, subkey, zero_nonce, aad, payload, payload, &tag);
    } else {
        const nonce = block_buf[24..48].*;
        try aeadEncryptDetached(key.algorithm, key.dek, nonce, aad, payload, payload, &tag);
    }
    @memcpy(block_buf[48..64], &tag);
}

/// Decrypt a `BRBODY02` block payload into `plain_payload_out` (which MAY alias `cipher_payload`),
/// authenticating header key commitment MAC + `(part_id, block_offset)` AAD!
pub fn decryptBodyBlockPayload(
    ring: Keyring,
    part_id: u32,
    block_offset: u32,
    header64: *const [64]u8,
    cipher_payload: []const u8,
    plain_payload_out: []u8,
) !void {
    try verifyBodyBlockHeader(ring, part_id, block_offset, header64);
    const meta = std.mem.readInt(u32, header64[20..24], .little);
    const unpacked = try unpackCipherMeta(meta);
    var key = ring.findKey(unpacked.key_id) orelse return error.UnknownEncryptionKey;
    defer key.wipe();

    var aad_buf: [56]u8 = undefined;
    const aad = formatBodyBlockAad(&aad_buf, header64[0..48], part_id, block_offset);
    const tag = header64[48..64].*;
    if (unpacked.alg == .aes_256_gcm) {
        var subkey = deriveBodyBlockSubkey(key.dek, part_id, block_offset, header64[24..40].*);
        defer std.crypto.secureZero(u8, &subkey);
        const zero_nonce: [24]u8 = @splat(0);
        try aeadDecryptDetached(.aes_256_gcm, subkey, zero_nonce, aad, cipher_payload, tag, plain_payload_out);
    } else {
        const nonce = header64[24..48].*;
        try aeadDecryptDetached(unpacked.alg, key.dek, nonce, aad, cipher_payload, tag, plain_payload_out);
    }
}

/// Wrap a 256-bit DEK under a root KEK (`BRKEY001`, 88 bytes fixed) for `encryption.key` / `repo.key`.
pub const wrapped_dek_bytes: usize = 8 + 1 + 3 + 4 + 24 + 32 + 16; // 88 bytes

pub fn wrapDek(io: std.Io, kek: [32]u8, dek: ActiveKey) ![wrapped_dek_bytes]u8 {
    var out: [wrapped_dek_bytes]u8 = undefined;
    @memcpy(out[0..8], zskey_magic);
    out[8] = @intFromEnum(dek.algorithm);
    out[9] = 1; // format v1
    out[10] = 0;
    out[11] = 0;
    std.mem.writeInt(u32, out[12..16], dek.key_id, .little);
    var nonce: [24]u8 = @splat(0);
    try io.randomSecure(&nonce);
    @memcpy(out[16..40], &nonce);
    var tag: [16]u8 = undefined;
    XChaCha20Poly1305.encrypt(out[40..72], &tag, &dek.dek, out[0..16], nonce, kek);
    @memcpy(out[72..88], &tag);
    return out;
}

pub fn unwrapDek(kek: [32]u8, wrapped: []const u8) !ActiveKey {
    if (wrapped.len != wrapped_dek_bytes or !std.mem.eql(u8, wrapped[0..8], zskey_magic) or wrapped[9] != 1) {
        return error.CorruptKeyEnvelope;
    }
    const alg = std.enums.fromInt(Algorithm, wrapped[8]) orelse return error.UnsupportedCipher;
    if (alg == .plaintext) return error.UnsupportedCipher;
    const raw_kid = std.mem.readInt(u32, wrapped[12..16], .little);
    if (raw_kid == 0 or raw_kid > std.math.maxInt(u24)) return error.CorruptKeyEnvelope;
    var dek_bytes: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &dek_bytes);
    XChaCha20Poly1305.decrypt(
        &dek_bytes,
        wrapped[40..72],
        wrapped[72..88].*,
        wrapped[0..16],
        wrapped[16..40].*,
        kek,
    ) catch return error.InvalidMasterKey;
    return .{
        .algorithm = alg,
        .key_id = @intCast(raw_kid),
        .dek = dek_bytes,
    };
}

pub const max_historical_keys: usize = 4096;

/// Heap-owned multi-key ring (`primary` + `historical`) with deterministic `secureZero` teardown.
pub const OwnedKeyring = struct {
    allocator: A,
    primary: ActiveKey,
    historical: []ActiveKey = &.{},

    pub fn initSingle(a: A, primary: ActiveKey) OwnedKeyring {
        return .{ .allocator = a, .primary = primary, .historical = &.{} };
    }

    pub fn view(self: *const OwnedKeyring) Keyring {
        return .{ .primary = self.primary, .historical = self.historical };
    }

    pub fn clone(self: *const OwnedKeyring, a: A) !OwnedKeyring {
        const hist: []ActiveKey = if (self.historical.len == 0) &.{} else try a.dupe(ActiveKey, self.historical);
        return .{
            .allocator = a,
            .primary = self.primary,
            .historical = hist,
        };
    }

    pub fn fromView(a: A, ring: Keyring) !OwnedKeyring {
        const hist: []ActiveKey = if (ring.historical.len == 0) &.{} else try a.dupe(ActiveKey, ring.historical);
        return .{
            .allocator = a,
            .primary = ring.primary,
            .historical = hist,
        };
    }

    pub fn deinit(self: *OwnedKeyring) void {
        self.primary.wipe();
        for (self.historical) |*hk| hk.wipe();
        if (self.historical.len != 0) self.allocator.free(self.historical);
        self.* = undefined;
    }

    pub fn maxKeyId(self: *const OwnedKeyring) u24 {
        var max_id = self.primary.key_id;
        for (self.historical) |hk| {
            if (hk.key_id > max_id) max_id = hk.key_id;
        }
        return max_id;
    }

    /// Mint a fresh CSPRNG `primary` DEK (`key_id = max_id + 1`) and move the prior `primary` into `historical`.
    pub fn rotate(self: *OwnedKeyring, io: std.Io, override_alg: ?Algorithm) !ActiveKey {
        if (self.historical.len >= max_historical_keys) return error.KeyringFull;
        const alg = override_alg orelse self.primary.algorithm;
        if (alg == .plaintext) return error.UnsupportedCipher;
        const next_id = try std.math.add(u24, self.maxKeyId(), 1);
        var dek_bytes: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &dek_bytes);
        try io.randomSecure(&dek_bytes);

        const new_hist = try self.allocator.alloc(ActiveKey, self.historical.len + 1);
        @memcpy(new_hist[0..self.historical.len], self.historical);
        new_hist[self.historical.len] = self.primary;
        for (self.historical) |*hk| hk.wipe();
        if (self.historical.len != 0) self.allocator.free(self.historical);
        self.historical = new_hist;
        self.primary = .{
            .algorithm = alg,
            .key_id = next_id,
            .dek = dek_bytes,
        };
        return self.primary;
    }
};

fn deriveKeyringFileMacSubkey(kek: [32]u8) [32]u8 {
    var prk = HkdfSha256.extract("zskeys01-file-mac-v1", &kek);
    defer std.crypto.secureZero(u8, &prk);
    var out: [32]u8 = undefined;
    HkdfSha256.expand(&out, "zskeys01-auth", prk);
    return out;
}

/// Encode a `Keyring` into a KEK-wrapped, whole-file MAC-authenticated `BRKEYS01` blob.
/// Prevents primary/historical key-swap, rollback-by-deletion of historical entries, or splice attacks.
pub fn encodeWrappedKeyringAlloc(a: A, io: std.Io, kek: [32]u8, ring: Keyring) ![]u8 {
    if (ring.primary.algorithm == .plaintext or ring.primary.key_id == 0) return error.UnsupportedCipher;
    if (ring.historical.len > max_historical_keys) return error.KeyringFull;
    const total_len = 8 + 4 + wrapped_dek_bytes + 4 + ring.historical.len * wrapped_dek_bytes + 32;
    const out = try a.alloc(u8, total_len);
    errdefer a.free(out);

    @memcpy(out[0..8], zskeys_magic);
    out[8] = 1; // v1
    out[9] = 0;
    out[10] = 0;
    out[11] = 0;
    const wrapped_primary = try wrapDek(io, kek, ring.primary);
    @memcpy(out[12 .. 12 + wrapped_dek_bytes], &wrapped_primary);
    var pos: usize = 12 + wrapped_dek_bytes;
    std.mem.writeInt(u32, out[pos..][0..4], @intCast(ring.historical.len), .little);
    pos += 4;
    for (ring.historical) |hk| {
        const wh = try wrapDek(io, kek, hk);
        @memcpy(out[pos..][0..wrapped_dek_bytes], &wh);
        pos += wrapped_dek_bytes;
    }
    var mac_key = deriveKeyringFileMacSubkey(kek);
    defer std.crypto.secureZero(u8, &mac_key);
    var mac: [32]u8 = undefined;
    HmacSha256.create(&mac, out[0..pos], &mac_key);
    @memcpy(out[pos..][0..32], &mac);
    std.debug.assert(pos + 32 == total_len);
    return out;
}

/// Authenticate and unwrap a `BRKEYS01` keyring blob under `kek` (also accepts legacy single-key 88B `BRKEY001`).
pub fn decodeWrappedKeyringAlloc(a: A, kek: [32]u8, bytes: []const u8) !OwnedKeyring {
    if (bytes.len == wrapped_dek_bytes and std.mem.eql(u8, bytes[0..8], zskey_magic)) {
        const primary = try unwrapDek(kek, bytes);
        return OwnedKeyring.initSingle(a, primary);
    }
    const min_len = 12 + wrapped_dek_bytes + 4 + 32;
    if (bytes.len < min_len or !std.mem.eql(u8, bytes[0..8], zskeys_magic)) {
        return error.CorruptKeyEnvelope;
    }
    if (bytes[8] != 1 or bytes[9] != 0 or bytes[10] != 0 or bytes[11] != 0) {
        return error.CorruptKeyEnvelope;
    }
    const hist_count = std.mem.readInt(u32, bytes[12 + wrapped_dek_bytes ..][0..4], .little);
    if (hist_count > max_historical_keys) return error.CorruptKeyEnvelope;
    const expected_len = 12 + wrapped_dek_bytes + 4 + @as(usize, hist_count) * wrapped_dek_bytes + 32;
    if (bytes.len != expected_len) return error.CorruptKeyEnvelope;

    const mac_pos = expected_len - 32;
    var mac_key = deriveKeyringFileMacSubkey(kek);
    defer std.crypto.secureZero(u8, &mac_key);
    var exp_mac: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &exp_mac);
    HmacSha256.create(&exp_mac, bytes[0..mac_pos], &mac_key);
    if (!std.crypto.timing_safe.eql([32]u8, exp_mac, bytes[mac_pos..][0..32].*)) {
        return error.InvalidMasterKey;
    }

    var primary = try unwrapDek(kek, bytes[12 .. 12 + wrapped_dek_bytes]);
    errdefer primary.wipe();

    const hist: []ActiveKey = if (hist_count == 0) &.{} else try a.alloc(ActiveKey, hist_count);
    var initialized: usize = 0;
    errdefer {
        for (hist[0..initialized]) |*hk| hk.wipe();
        if (hist.len != 0) a.free(hist);
    }
    var pos: usize = 12 + wrapped_dek_bytes + 4;
    for (0..hist_count) |i| {
        const hk = try unwrapDek(kek, bytes[pos..][0..wrapped_dek_bytes]);
        if (hk.key_id == primary.key_id) return error.CorruptKeyEnvelope;
        for (hist[0..initialized]) |prev| {
            if (prev.key_id == hk.key_id) return error.CorruptKeyEnvelope;
        }
        hist[i] = hk;
        initialized += 1;
        pos += wrapped_dek_bytes;
    }
    return .{
        .allocator = a,
        .primary = primary,
        .historical = hist,
    };
}

pub fn parseAlgorithmName(name: []const u8) error{UnsupportedCipher}!Algorithm {
    if (std.ascii.eqlIgnoreCase(name, "xchacha20-poly1305") or std.ascii.eqlIgnoreCase(name, "xchacha20_poly1305")) {
        return .xchacha20_poly1305;
    }
    if (std.ascii.eqlIgnoreCase(name, "aes-256-gcm") or std.ascii.eqlIgnoreCase(name, "aes_256_gcm")) {
        return .aes_256_gcm;
    }
    return error.UnsupportedCipher;
}

/// Parse a 256-bit KEK from raw bytes: either exact 32 raw bytes (preserving trailing `0x0a`!),
/// or 64 hex characters (optionally terminated by `\n` or `\r\n`).
pub fn parseKekMaterial(raw: []const u8) ![32]u8 {
    if (raw.len == 32) return raw[0..32].*;
    var trimmed = raw;
    if (trimmed.len == 65 and trimmed[64] == '\n') {
        trimmed = trimmed[0..64];
    } else if (trimmed.len == 66 and trimmed[64] == '\r' and trimmed[65] == '\n') {
        trimmed = trimmed[0..64];
    }
    if (trimmed.len == 64) {
        var out: [32]u8 = undefined;
        _ = std.fmt.hexToBytes(&out, trimmed) catch return error.InvalidMasterKeyFormat;
        return out;
    }
    return error.InvalidMasterKeyFormat;
}

/// Load a 256-bit master KEK from either `key_file_path` (`0o600` regular file on POSIX)
/// or `env_value` (`BURNISH_ENCRYPTION_KEY`), rejecting simultaneous conflicting sources or world/group-readable files.
pub fn loadKekFromFileOrEnv(io: std.Io, key_file_path: ?[]const u8, env_value: ?[]const u8) !?[32]u8 {
    const has_file = key_file_path != null and key_file_path.?.len != 0;
    const has_env = env_value != null and env_value.?.len != 0;
    if (!has_file and !has_env) return null;
    if (has_file) {
        const path = key_file_path.?;
        const cwd = std.Io.Dir.cwd();
        const f: std.Io.File = if (comptime @import("builtin").os.tag != .windows) blk_f: {
            if (path.len == 0 or path.len >= std.fs.max_path_bytes) return error.InvalidKeyFile;
            var path_z_buf: [std.fs.max_path_bytes]u8 = undefined;
            @memcpy(path_z_buf[0..path.len], path);
            path_z_buf[path.len] = 0;
            const path_z: [:0]const u8 = path_z_buf[0..path.len :0];
            const flags: std.posix.O = .{
                .ACCMODE = .RDONLY,
                .CLOEXEC = true,
                .NOFOLLOW = true,
                .NONBLOCK = true,
            };
            var fd: std.posix.fd_t = -1;
            while (true) {
                const rc = std.c.openat(cwd.handle, path_z.ptr, flags, @as(std.c.mode_t, 0));
                if (rc >= 0) {
                    fd = @intCast(rc);
                    break;
                }
                const err = std.posix.errno(rc);
                if (err == .INTR) continue;
                return error.InvalidKeyFile;
            }
            break :blk_f .{ .handle = fd, .flags = .{ .nonblocking = false } };
        } else try cwd.openFile(io, path, .{ .mode = .read_only, .allow_directory = false });
        defer f.close(io);
        const st = try f.stat(io);
        if (st.kind != .file) return error.InvalidKeyFile;
        if (comptime @import("builtin").os.tag != .windows) {
            if ((st.permissions.toMode() & 0o077) != 0) return error.InsecureKeyFilePermissions;
        }
        if (st.size == 0 or st.size > 256) return error.InvalidMasterKeyFormat;
        var buf: [256]u8 = undefined;
        defer std.crypto.secureZero(u8, &buf);
        const n = try f.readPositionalAll(io, buf[0..@intCast(st.size)], 0);
        if (n != st.size) return error.InputOutput;
        const parsed = try parseKekMaterial(buf[0..n]);
        if (has_env) {
            var env_kek = try parseKekMaterial(env_value.?);
            defer std.crypto.secureZero(u8, &env_kek);
            if (!std.crypto.timing_safe.eql([32]u8, parsed, env_kek)) {
                return error.ConflictingEncryptionKeys;
            }
        }
        return parsed;
    }
    return try parseKekMaterial(env_value.?);
}

/// Atomically write `BRKEYS01` keyring file with `0o600` permissions + file/directory fsync.
pub fn writeKeyringFileAtomic(
    a: A,
    io: std.Io,
    dir: std.Io.Dir,
    sub_path: []const u8,
    kek: [32]u8,
    ring: Keyring,
) !void {
    const durability = @import("../journal/durability.zig");
    const encoded = try encodeWrappedKeyringAlloc(a, io, kek, ring);
    defer a.free(encoded);
    var tmp_buf: [128]u8 = undefined;
    const tmp_name = try std.fmt.bufPrint(&tmp_buf, "{s}.tmp", .{sub_path});
    const perms: std.Io.File.Permissions = if (comptime @import("builtin").os.tag != .windows) .fromMode(0o600) else .default_file;
    const f = try dir.createFile(io, tmp_name, .{ .read = true, .truncate = true, .permissions = perms });
    errdefer dir.deleteFile(io, tmp_name) catch {};
    {
        errdefer f.close(io);
        if (comptime @import("builtin").os.tag != .windows) {
            try f.setPermissions(io, .fromMode(0o600));
        }
        try f.writePositionalAll(io, encoded, 0);
        try durability.file(io, f);
    }
    f.close(io);
    try dir.rename(tmp_name, dir, sub_path, io);
    try durability.directory(io, dir);
}

pub fn deriveInitialDek(kek: [32]u8, domain: [16]u8, alg: Algorithm) ActiveKey {
    var info: [33]u8 = undefined;
    @memcpy(info[0..16], "zs-init-dek-v1\x00\x01");
    info[16] = @intFromEnum(alg);
    @memcpy(info[17..33], &domain);
    var prk = HkdfSha256.extract("zs-cluster-root-kek-v1", &kek);
    defer std.crypto.secureZero(u8, &prk);
    var dek_bytes: [32]u8 = undefined;
    HkdfSha256.expand(&dek_bytes, &info, prk);
    return .{
        .algorithm = alg,
        .key_id = 1,
        .dek = dek_bytes,
    };
}

/// Load existing `encryption.key` under `kek` (verifying `0o600` on POSIX) or initialize deterministic cluster `key_id = 1` on first boot.
pub fn loadOrInitKeyringFile(
    a: A,
    io: std.Io,
    dir: std.Io.Dir,
    sub_path: []const u8,
    kek: [32]u8,
    default_alg: Algorithm,
    allow_init: bool,
) !OwnedKeyring {
    return loadOrInitKeyringFileWithDomain(a, io, dir, sub_path, kek, @splat(0), default_alg, allow_init);
}

pub fn loadOrInitKeyringFileWithDomain(
    a: A,
    io: std.Io,
    dir: std.Io.Dir,
    sub_path: []const u8,
    kek: [32]u8,
    domain: [16]u8,
    default_alg: Algorithm,
    allow_init: bool,
) !OwnedKeyring {
    if (default_alg == .plaintext) return error.UnsupportedCipher;
    if (dir.openFile(io, sub_path, .{ .mode = .read_only, .allow_directory = false })) |f| {
        defer f.close(io);
        const st = try f.stat(io);
        if (st.kind != .file) return error.CorruptKeyEnvelope;
        if (comptime @import("builtin").os.tag != .windows) {
            if ((st.permissions.toMode() & 0o077) != 0) return error.InsecureKeyFilePermissions;
        }
        if (st.size > 16 * 1024 * 1024) return error.CorruptKeyEnvelope;
        const buf = try a.alloc(u8, @intCast(st.size));
        defer a.free(buf);
        if (try f.readPositionalAll(io, buf, 0) != buf.len) return error.CorruptKeyEnvelope;
        return try decodeWrappedKeyringAlloc(a, kek, buf);
    } else |err| switch (err) {
        error.FileNotFound => {
            if (!allow_init) return error.MissingKeyringFile;
            const primary = deriveInitialDek(kek, domain, default_alg);
            const ring = OwnedKeyring.initSingle(a, primary);
            errdefer {
                var copy = ring;
                copy.deinit();
            }
            try writeKeyringFileAtomic(a, io, dir, sub_path, kek, ring.view());
            return ring;
        },
        else => return err,
    }
}

/// Thread-safe shared keyring + KEK owner used by `EncryptedStorageIo`, `SharedWal`, `MetaState`, and `ShardEngine`.
pub const CipherHandle = struct {
    allocator: A,
    io: std.Io,
    kek: [32]u8,
    mutex: std.Io.Mutex = .init,
    ring: OwnedKeyring,
    last_auth_failure: std.atomic.Value(u8) = .init(0),

    pub const AuthFailure = enum(u8) {
        none = 0,
        plaintext_in_encrypted_store = 1,
        unknown_key_id = 2,
        invalid_key_or_tampered = 3,
        corrupt_envelope = 4,
    };

    pub fn create(a: A, io: std.Io, kek: [32]u8, ring: OwnedKeyring) !*CipherHandle {
        const self = try a.create(CipherHandle);
        self.* = .{
            .allocator = a,
            .io = io,
            .kek = kek,
            .ring = ring,
        };
        return self;
    }

    pub fn destroy(self: *CipherHandle) void {
        const a = self.allocator;
        std.crypto.secureZero(u8, &self.kek);
        self.ring.deinit();
        self.* = undefined;
        a.destroy(self);
    }

    pub fn kekBytes(self: *CipherHandle) [32]u8 {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.kek;
    }

    pub fn primaryKey(self: *CipherHandle) ActiveKey {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.ring.primary;
    }

    pub fn findKey(self: *CipherHandle, key_id: u24) ?ActiveKey {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.ring.view().findKey(key_id);
    }

    pub fn snapshotOwned(self: *CipherHandle, a: A) !OwnedKeyring {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.ring.clone(a);
    }

    /// Install an updated `OwnedKeyring` (taking ownership) and persist `encryption.key` if `persist_dir != null`.
    pub fn installOwnedRing(self: *CipherHandle, next_ring: OwnedKeyring, persist_dir: ?std.Io.Dir, sub_path: []const u8) !ActiveKey {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (persist_dir) |dir| {
            try writeKeyringFileAtomic(self.allocator, self.io, dir, sub_path, self.kek, next_ring.view());
        }
        self.ring.deinit();
        self.ring = next_ring;
        return self.ring.primary;
    }

    pub fn noteFailure(self: *CipherHandle, kind: AuthFailure) void {
        self.last_auth_failure.store(@intFromEnum(kind), .release);
    }

    pub fn lastFailure(self: *const CipherHandle) AuthFailure {
        return @enumFromInt(self.last_auth_failure.load(.acquire));
    }

    /// Encrypt `plain` as `BREAT001` and write atomically via `<sub_path>.tmp` + fsync + rename + dir fsync.
    pub fn writeZseatFileAtomic(
        self: *CipherHandle,
        a: A,
        dir: std.Io.Dir,
        sub_path: []const u8,
        label: []const u8,
        extra: []const u8,
        plain: []const u8,
    ) !void {
        const durability = @import("../journal/durability.zig");
        var pkey = self.primaryKey();
        defer pkey.wipe();
        const ctx = hashContextTag(label, extra);
        const enc = try encryptZseatRandomAlloc(a, self.io, pkey, ctx, plain);
        defer a.free(enc);

        var tmp_buf: [256]u8 = undefined;
        const tmp_name = try std.fmt.bufPrint(&tmp_buf, "{s}.tmp", .{sub_path});
        const f = try dir.createFile(self.io, tmp_name, .{ .read = true, .truncate = true });
        errdefer dir.deleteFile(self.io, tmp_name) catch {};
        {
            errdefer f.close(self.io);
            try f.writePositionalAll(self.io, enc, 0);
            try durability.file(self.io, f);
        }
        f.close(self.io);
        try dir.rename(tmp_name, dir, sub_path, self.io);
        try durability.directory(self.io, dir);
    }

    /// Read and authenticate a `BREAT001` file, failing closed on plaintext downgrade, wrong key, or corruption.
    /// Returns `error.FileNotFound` ONLY when `sub_path` does not exist.
    pub fn readZseatFileAlloc(
        self: *CipherHandle,
        a: A,
        dir: std.Io.Dir,
        sub_path: []const u8,
        label: []const u8,
        extra: []const u8,
        max_plain_bytes: usize,
    ) ![]u8 {
        const f = try dir.openFile(self.io, sub_path, .{ .mode = .read_only });
        defer f.close(self.io);
        const sz = (try f.stat(self.io)).size;
        const max_chunks = (max_plain_bytes / zseat_chunk_plain_bytes) + 2;
        const max_enc = zseat_header_bytes +| max_plain_bytes +| (max_chunks * aead_tag_bytes);
        if (sz > max_enc) return error.FileTooLarge;
        const enc = try a.alloc(u8, @intCast(sz));
        defer a.free(enc);
        if (try f.readPositionalAll(self.io, enc, 0) != enc.len) return error.CorruptEncryptedEnvelope;
        if (enc.len < zseat_header_bytes or !std.mem.eql(u8, enc[0..8], zseat_magic)) {
            self.noteFailure(.plaintext_in_encrypted_store);
            return error.PlaintextFileInEncryptedStore;
        }
        var snap = try self.snapshotOwned(a);
        defer snap.deinit();
        const ctx = hashContextTag(label, extra);
        return decryptZseatAlloc(a, snap.view(), ctx, enc) catch |err| {
            switch (err) {
                error.UnknownEncryptionKey => self.noteFailure(.unknown_key_id),
                error.AuthenticationFailed => self.noteFailure(.invalid_key_or_tampered),
                else => self.noteFailure(.corrupt_envelope),
            }
            return err;
        };
    }
};

// ============================================================================
// `BREAT002` Random-Access 64 KiB Chunked AEAD Primitives (`EncryptedStorageIo`)
// ============================================================================
// Layout:
//   Header (64B):
//     [0..8]   : "BREAT002"
//     [8..16]  : logical_len: u64 (LE)
//     [16]     : alg: u8 (1 = XChaCha20-Poly1305, 2 = AES-256-GCM)
//     [17]     : file_domain: u8 (0 = generic segment/map/body/image, 1 = manifest, 2 = restart_head)
//     [18..20] : reserved = 0
//     [20..24] : key_id: u32 (LE, u24 > 0)
//     [24..48] : file_salt: [24]u8 (CSPRNG)
//     [48..64] : hdr_mac: [16]u8 = HmacSha256(file_prk, "zseat002-hdr-v1\x00" || hdr[0..48])[0..16]
//   Chunk `c` at `64 + c * (32 + 65536)`:
//     [0..16]  : chunk_nonce: [16]u8 (fresh 128-bit CSPRNG on every write/RMW!)
//     [16..32] : aead_tag: [16]u8 (AAD binds alg, key_id, file_domain, file_salt, chunk_idx, plain_len)
//     [32..]   : ciphertext[<= 65536] (unpadded final chunk)
//   Per-chunk subkey: `HmacSha256(file_prk, "zseat2-ck\x00" || chunk_idx_le8 || chunk_nonce16)`
//   with zero nonce (`@splat(0)`) -> 128-bit CSPRNG collision resistance for BOTH XChaCha20 AND AES-256-GCM!

pub const Zseat2FileDomain = enum(u8) {
    generic = 0,
    manifest = 1,
    restart_head = 2,
};

pub const Zseat2FileHeader = struct {
    logical_len: u64,
    alg: Algorithm,
    file_domain: Zseat2FileDomain = .generic,
    key_id: u24,
    file_salt: [24]u8,
    file_prk: [32]u8,

    pub fn wipe(self: *Zseat2FileHeader) void {
        std.crypto.secureZero(u8, &self.file_prk);
        self.* = undefined;
    }
};

pub fn zseat2PhysicalSizeChecked(logical_len: u64) error{CorruptEncryptedEnvelope}!u64 {
    if (logical_len == 0) return zseat2_header_bytes;
    const chunks = ((logical_len - 1) / zseat_chunk_plain_bytes) + 1;
    const overhead = std.math.mul(u64, chunks, zseat2_chunk_overhead_bytes) catch return error.CorruptEncryptedEnvelope;
    const body = std.math.add(u64, logical_len, overhead) catch return error.CorruptEncryptedEnvelope;
    return std.math.add(u64, zseat2_header_bytes, body) catch return error.CorruptEncryptedEnvelope;
}

pub fn zseat2PhysicalSize(logical_len: u64) u64 {
    return zseat2PhysicalSizeChecked(logical_len) catch std.math.maxInt(u64);
}

/// Exact inverse of `zseat2PhysicalSize`. Returns `null` if `phys_size` cannot
/// correspond to any intact `BREAT002` file (truncated header or partial chunk overhead).
pub fn zseat2LogicalSizeFromPhysical(phys_size: u64) ?u64 {
    if (phys_size < zseat2_header_bytes) return null;
    const body = phys_size - zseat2_header_bytes;
    if (body == 0) return 0;
    const full_chunks = body / zseat2_chunk_disk_bytes;
    const rem = body % zseat2_chunk_disk_bytes;
    if (rem == 0) {
        return std.math.mul(u64, full_chunks, zseat_chunk_plain_bytes) catch null;
    }
    if (rem <= zseat2_chunk_overhead_bytes) return null;
    const base = std.math.mul(u64, full_chunks, zseat_chunk_plain_bytes) catch return null;
    return std.math.add(u64, base, rem - zseat2_chunk_overhead_bytes) catch null;
}

pub fn deriveZseat2FilePrk(dek: [32]u8, file_salt: [24]u8) [32]u8 {
    return HkdfSha256.extract(&file_salt, &dek);
}

pub fn encodeZseat2Header(out: *[zseat2_header_bytes]u8, hdr: Zseat2FileHeader) void {
    @memcpy(out[0..8], zseat2_magic);
    std.mem.writeInt(u64, out[8..16], hdr.logical_len, .little);
    out[16] = @intFromEnum(hdr.alg);
    out[17] = @intFromEnum(hdr.file_domain);
    out[18] = 0;
    out[19] = 0;
    std.mem.writeInt(u32, out[20..24], hdr.key_id, .little);
    @memcpy(out[24..48], &hdr.file_salt);

    var msg: [64]u8 = undefined;
    @memcpy(msg[0..16], "zseat002-hdr-v1\x00");
    @memcpy(msg[16..64], out[0..48]);
    var mac: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &mac);
    HmacSha256.create(&mac, &msg, &hdr.file_prk);
    @memcpy(out[48..64], mac[0..16]);
}

pub const Zseat2HeaderCheck = struct {
    hdr: Zseat2FileHeader,
    phys_size_mismatch: bool,
};

pub fn verifyZseat2HeaderAllowTorn(handle: *CipherHandle, raw: *const [zseat2_header_bytes]u8, actual_phys_size: u64) !Zseat2HeaderCheck {
    if (!std.mem.eql(u8, raw[0..8], zseat2_magic)) {
        handle.noteFailure(.plaintext_in_encrypted_store);
        return error.PlaintextFileInEncryptedStore;
    }
    const logical_len = std.mem.readInt(u64, raw[8..16], .little);
    const alg = std.enums.fromInt(Algorithm, raw[16]) orelse {
        handle.noteFailure(.corrupt_envelope);
        return error.UnsupportedCipher;
    };
    const file_domain = std.enums.fromInt(Zseat2FileDomain, raw[17]) orelse {
        handle.noteFailure(.corrupt_envelope);
        return error.CorruptEncryptedEnvelope;
    };
    if (alg == .plaintext or raw[18] != 0 or raw[19] != 0) {
        handle.noteFailure(.corrupt_envelope);
        return error.CorruptEncryptedEnvelope;
    }
    const raw_kid = std.mem.readInt(u32, raw[20..24], .little);
    if (raw_kid == 0 or raw_kid > std.math.maxInt(u24)) {
        handle.noteFailure(.corrupt_envelope);
        return error.CorruptEncryptedEnvelope;
    }
    const key_id: u24 = @intCast(raw_kid);
    var key = handle.findKey(key_id) orelse {
        handle.noteFailure(.unknown_key_id);
        return error.UnknownEncryptionKey;
    };
    defer key.wipe();
    if (key.algorithm != alg) {
        handle.noteFailure(.corrupt_envelope);
        return error.UnsupportedCipher;
    }
    const file_salt = raw[24..48].*;
    var prk = deriveZseat2FilePrk(key.dek, file_salt);
    errdefer std.crypto.secureZero(u8, &prk);

    var msg: [64]u8 = undefined;
    @memcpy(msg[0..16], "zseat002-hdr-v1\x00");
    @memcpy(msg[16..64], raw[0..48]);
    var exp_mac: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &exp_mac);
    HmacSha256.create(&exp_mac, &msg, &prk);
    if (!std.crypto.timing_safe.eql([16]u8, exp_mac[0..16].*, raw[48..64].*)) {
        handle.noteFailure(.invalid_key_or_tampered);
        return error.InvalidEncryptionKey;
    }
    const exp_phys = zseat2PhysicalSizeChecked(logical_len) catch {
        std.crypto.secureZero(u8, &prk);
        handle.noteFailure(.corrupt_envelope);
        return error.CorruptEncryptedEnvelope;
    };
    return .{
        .hdr = .{
            .logical_len = logical_len,
            .alg = alg,
            .file_domain = file_domain,
            .key_id = key_id,
            .file_salt = file_salt,
            .file_prk = prk,
        },
        .phys_size_mismatch = actual_phys_size != exp_phys,
    };
}

pub fn verifyZseat2Header(handle: *CipherHandle, raw: *const [zseat2_header_bytes]u8, actual_phys_size: u64) !Zseat2FileHeader {
    var chk = try verifyZseat2HeaderAllowTorn(handle, raw, actual_phys_size);
    if (chk.phys_size_mismatch) {
        chk.hdr.wipe();
        handle.noteFailure(.corrupt_envelope);
        return error.CorruptEncryptedEnvelope;
    }
    return chk.hdr;
}

fn deriveZseat2ChunkKey(file_prk: [32]u8, chunk_idx: u64, chunk_nonce: [16]u8) [32]u8 {
    var msg: [34]u8 = undefined;
    @memcpy(msg[0..10], "zseat2-ck\x00");
    std.mem.writeInt(u64, msg[10..18], chunk_idx, .little);
    @memcpy(msg[18..34], &chunk_nonce);
    var subkey: [32]u8 = undefined;
    HmacSha256.create(&subkey, &msg, &file_prk);
    return subkey;
}

fn formatZseat2ChunkAad(
    out: *[53]u8,
    alg: Algorithm,
    key_id: u24,
    file_domain: Zseat2FileDomain,
    file_salt: [24]u8,
    chunk_idx: u64,
    plain_len: u32,
) []const u8 {
    @memcpy(out[0..12], "BREAT002-CHK");
    std.mem.writeInt(u32, out[12..16], packCipherMeta(alg, key_id), .little);
    out[16] = @intFromEnum(file_domain);
    @memcpy(out[17..41], &file_salt);
    std.mem.writeInt(u64, out[41..49], chunk_idx, .little);
    std.mem.writeInt(u32, out[49..53], plain_len, .little);
    return out[0..53];
}

/// Encrypt one `BREAT002` chunk (`plain.len <= 65536`) into `dst[0 .. 32 + plain.len]`.
pub fn encryptZseat2Chunk(
    io: std.Io,
    hdr: Zseat2FileHeader,
    chunk_idx: u64,
    plain: []const u8,
    dst: []u8,
) !void {
    std.debug.assert(plain.len <= zseat_chunk_plain_bytes);
    std.debug.assert(dst.len == zseat2_chunk_overhead_bytes + plain.len);
    var cnonce: [16]u8 = undefined;
    try io.randomSecure(&cnonce);
    @memcpy(dst[0..16], &cnonce);

    var subkey = deriveZseat2ChunkKey(hdr.file_prk, chunk_idx, cnonce);
    defer std.crypto.secureZero(u8, &subkey);
    var aad_buf: [53]u8 = undefined;
    const aad = formatZseat2ChunkAad(&aad_buf, hdr.alg, hdr.key_id, hdr.file_domain, hdr.file_salt, chunk_idx, @intCast(plain.len));
    const zero_nonce: [24]u8 = @splat(0);
    var tag: [16]u8 = undefined;
    try aeadEncryptDetached(hdr.alg, subkey, zero_nonce, aad, plain, dst[32..][0..plain.len], &tag);
    @memcpy(dst[16..32], &tag);
}

/// Decrypt and authenticate one `BREAT002` chunk (`src.len == 32 + plain_out.len`).
pub fn decryptZseat2Chunk(
    hdr: Zseat2FileHeader,
    chunk_idx: u64,
    src: []const u8,
    plain_out: []u8,
) !void {
    if (src.len != zseat2_chunk_overhead_bytes + plain_out.len or plain_out.len > zseat_chunk_plain_bytes) {
        return error.CorruptEncryptedEnvelope;
    }
    const cnonce = src[0..16].*;
    const tag = src[16..32].*;
    var subkey = deriveZseat2ChunkKey(hdr.file_prk, chunk_idx, cnonce);
    defer std.crypto.secureZero(u8, &subkey);
    var aad_buf: [53]u8 = undefined;
    const aad = formatZseat2ChunkAad(&aad_buf, hdr.alg, hdr.key_id, hdr.file_domain, hdr.file_salt, chunk_idx, @intCast(plain_out.len));
    const zero_nonce: [24]u8 = @splat(0);
    try aeadDecryptDetached(hdr.alg, subkey, zero_nonce, aad, src[32..], tag, plain_out);
}

// ============================================================================
// `BRWALSG1` Segmented WAL Header + Per-Entry AEAD + Keyed Frame MAC
// ============================================================================

pub const WalSegmentCipher = struct {
    seg_id: u64,
    alg: Algorithm,
    key_id: u24,
    seg_salt: [24]u8,
    seg_prk: [32]u8,

    pub fn wipe(self: *WalSegmentCipher) void {
        std.crypto.secureZero(u8, &self.seg_prk);
        self.* = undefined;
    }
};

pub fn initWalSegmentCipher(io: std.Io, seg_id: u64, key: ActiveKey, out_hdr: *[zswal_seg_header_bytes]u8) !WalSegmentCipher {
    if (key.algorithm == .plaintext or key.key_id == 0) return error.UnsupportedCipher;
    var salt: [24]u8 = undefined;
    try io.randomSecure(&salt);
    const prk = HkdfSha256.extract(&salt, &key.dek);

    @memcpy(out_hdr[0..8], brwal_seg_magic);
    std.mem.writeInt(u64, out_hdr[8..16], seg_id, .little);
    out_hdr[16] = @intFromEnum(key.algorithm);
    out_hdr[17] = 0;
    out_hdr[18] = 0;
    out_hdr[19] = 0;
    std.mem.writeInt(u32, out_hdr[20..24], key.key_id, .little);
    @memcpy(out_hdr[24..48], &salt);

    var msg: [64]u8 = undefined;
    @memcpy(msg[0..16], "zswalsg1-hdr-v1\x00");
    @memcpy(msg[16..64], out_hdr[0..48]);
    var mac: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &mac);
    HmacSha256.create(&mac, &msg, &prk);
    @memcpy(out_hdr[48..64], mac[0..16]);

    return .{
        .seg_id = seg_id,
        .alg = key.algorithm,
        .key_id = key.key_id,
        .seg_salt = salt,
        .seg_prk = prk,
    };
}

pub fn verifyWalSegmentHeader(handle: *CipherHandle, expected_seg_id: u64, raw: *const [zswal_seg_header_bytes]u8) !WalSegmentCipher {
    if (!std.mem.eql(u8, raw[0..8], brwal_seg_magic)) {
        handle.noteFailure(.plaintext_in_encrypted_store);
        return error.PlaintextWalInEncryptedStore;
    }
    const seg_id = std.mem.readInt(u64, raw[8..16], .little);
    if (seg_id != expected_seg_id) {
        handle.noteFailure(.corrupt_envelope);
        return error.CorruptLog;
    }
    const alg = std.enums.fromInt(Algorithm, raw[16]) orelse {
        handle.noteFailure(.corrupt_envelope);
        return error.UnsupportedCipher;
    };
    if (alg == .plaintext or raw[17] != 0 or raw[18] != 0 or raw[19] != 0) {
        handle.noteFailure(.corrupt_envelope);
        return error.CorruptLog;
    }
    const raw_kid = std.mem.readInt(u32, raw[20..24], .little);
    if (raw_kid == 0 or raw_kid > std.math.maxInt(u24)) {
        handle.noteFailure(.corrupt_envelope);
        return error.CorruptLog;
    }
    const key_id: u24 = @intCast(raw_kid);
    var key = handle.findKey(key_id) orelse {
        handle.noteFailure(.unknown_key_id);
        return error.UnknownEncryptionKey;
    };
    defer key.wipe();
    if (key.algorithm != alg) {
        handle.noteFailure(.corrupt_envelope);
        return error.UnsupportedCipher;
    }
    const salt = raw[24..48].*;
    var prk = HkdfSha256.extract(&salt, &key.dek);
    errdefer std.crypto.secureZero(u8, &prk);

    var msg: [64]u8 = undefined;
    @memcpy(msg[0..16], "zswalsg1-hdr-v1\x00");
    @memcpy(msg[16..64], raw[0..48]);
    var exp_mac: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &exp_mac);
    HmacSha256.create(&exp_mac, &msg, &prk);
    if (!std.crypto.timing_safe.eql([16]u8, exp_mac[0..16].*, raw[48..64].*)) {
        handle.noteFailure(.invalid_key_or_tampered);
        return error.InvalidEncryptionKey;
    }
    return .{
        .seg_id = seg_id,
        .alg = alg,
        .key_id = key_id,
        .seg_salt = salt,
        .seg_prk = prk,
    };
}

fn deriveWalEntrySubkey(seg_prk: [32]u8, entry_salt: [16]u8) [32]u8 {
    var msg: [26]u8 = undefined;
    @memcpy(msg[0..10], "zswal-ek1\x00");
    @memcpy(msg[10..26], &entry_salt);
    var subkey: [32]u8 = undefined;
    HmacSha256.create(&subkey, &msg, &seg_prk);
    return subkey;
}

fn formatWalEntryAad(
    out: *[46]u8,
    seg_id: u64,
    group: u64,
    index: u64,
    term: u64,
    raw_kind: u16,
) []const u8 {
    @memcpy(out[0..12], "BRWAL-ENT-V1");
    std.mem.writeInt(u64, out[12..20], seg_id, .little);
    std.mem.writeInt(u64, out[20..28], group, .little);
    std.mem.writeInt(u64, out[28..36], index, .little);
    std.mem.writeInt(u64, out[36..44], term, .little);
    std.mem.writeInt(u16, out[44..46], raw_kind, .little);
    return out[0..46];
}

/// Encrypt a stored WAL entry payload (`plain` = compressed or raw payload) into `dst[0 .. 32 + plain.len]`.
pub fn encryptWalEntryPayload(
    io: std.Io,
    sc: WalSegmentCipher,
    group: u64,
    index: u64,
    term: u64,
    raw_kind: u16,
    plain: []const u8,
    dst: []u8,
) !void {
    std.debug.assert(dst.len == zswal_entry_overhead_bytes + plain.len);
    var esalt: [16]u8 = undefined;
    try io.randomSecure(&esalt);
    @memcpy(dst[0..16], &esalt);

    var subkey = deriveWalEntrySubkey(sc.seg_prk, esalt);
    defer std.crypto.secureZero(u8, &subkey);
    var aad_buf: [46]u8 = undefined;
    const aad = formatWalEntryAad(&aad_buf, sc.seg_id, group, index, term, raw_kind);
    const zero_nonce: [24]u8 = @splat(0);
    var tag: [16]u8 = undefined;
    try aeadEncryptDetached(sc.alg, subkey, zero_nonce, aad, plain, dst[32..][0..plain.len], &tag);
    @memcpy(dst[16..32], &tag);
}

/// Decrypt a stored WAL entry payload (`src` = `entry_salt[16] || tag[16] || ciphertext`) into `plain_out` (may alias `src[32..]`).
pub fn decryptWalEntryPayload(
    sc: WalSegmentCipher,
    group: u64,
    index: u64,
    term: u64,
    raw_kind: u16,
    src: []const u8,
    plain_out: []u8,
) !void {
    if (src.len < zswal_entry_overhead_bytes or src.len - zswal_entry_overhead_bytes != plain_out.len) {
        return error.CorruptLog;
    }
    const esalt = src[0..16].*;
    const tag = src[16..32].*;
    var subkey = deriveWalEntrySubkey(sc.seg_prk, esalt);
    defer std.crypto.secureZero(u8, &subkey);
    var aad_buf: [46]u8 = undefined;
    const aad = formatWalEntryAad(&aad_buf, sc.seg_id, group, index, term, raw_kind);
    const zero_nonce: [24]u8 = @splat(0);
    aeadDecryptDetached(sc.alg, subkey, zero_nonce, aad, src[32..], tag, plain_out) catch return error.CorruptLog;
}

/// Compute 128-bit keyed HMAC over `(seg_id, frame_offset, frame_header_and_body)` so
/// HardState, Snapshot, and `resetGroup` tombstones cannot be forged or replayed across offsets/segments.
pub fn computeWalFrameMac(
    sc: WalSegmentCipher,
    frame_offset: u64,
    header_and_body: []const u8,
) [zswal_frame_mac_bytes]u8 {
    var h = HmacSha256.init(&sc.seg_prk);
    h.update("zswal-frm-v1\x00");
    var meta: [16]u8 = undefined;
    std.mem.writeInt(u64, meta[0..8], sc.seg_id, .little);
    std.mem.writeInt(u64, meta[8..16], frame_offset, .little);
    h.update(&meta);
    h.update(header_and_body);
    var full: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &full);
    h.final(&full);
    return full[0..zswal_frame_mac_bytes].*;
}

test "at_rest_cipher BREAT001 multi-chunk AEAD, deterministic blob dedup, DEK/KEK wrap, and tamper rejection" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    const kek: [32]u8 = @splat(0x42);
    const dek = ActiveKey{
        .algorithm = .xchacha20_poly1305,
        .key_id = 7,
        .dek = @splat(0x99),
    };
    const wrapped = try wrapDek(io, kek, dek);
    const unwrapped = try unwrapDek(kek, &wrapped);
    try std.testing.expectEqual(dek.key_id, unwrapped.key_id);
    try std.testing.expectEqualSlices(u8, &dek.dek, &unwrapped.dek);

    var wrong_kek = kek;
    wrong_kek[0] ^= 1;
    try std.testing.expectError(error.InvalidMasterKey, unwrapDek(wrong_kek, &wrapped));

    // Multi-chunk (> 128 KiB) BREAT001 round-trip + tamper detection
    const plain = try a.alloc(u8, 150 * 1024 + 17);
    defer a.free(plain);
    for (plain, 0..) |*b, idx| b.* = @truncate(idx *% 31 + 7);

    const ctx = hashContextTag("manifest", "bck-1");
    const enc = try encryptZseatRandomAlloc(a, io, dek, ctx, plain);
    defer a.free(enc);
    try std.testing.expect(std.mem.indexOf(u8, enc, plain[0..64]) == null);

    const ring = Keyring{ .primary = dek };
    const dec = try decryptZseatAlloc(a, ring, ctx, enc);
    defer a.free(dec);
    try std.testing.expectEqualSlices(u8, plain, dec);

    // Wrong context tag fails closed
    const bad_ctx = hashContextTag("manifest", "bck-2");
    try std.testing.expectError(error.AuthenticationFailed, decryptZseatAlloc(a, ring, bad_ctx, enc));

    // Deterministic backup blob encryption deduplicates identical chunks byte-for-byte
    // via streaming `DeterministicBlobStreamWriter` + `decryptZseatDeterministicBlobFromFileAlloc`.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const bid1 = dek.hmacBlobId(plain);
    const bid2 = dek.hmacBlobId(plain);
    try std.testing.expectEqualSlices(u8, &bid1, &bid2);
    for ([_][]const u8{ "dedup-1.bin", "dedup-2.bin" }) |fname| {
        const wf = try tmp.dir.createFile(io, fname, .{ .read = true, .truncate = true });
        defer wf.close(io);
        var sw = try DeterministicBlobStreamWriter.init(a, io, wf, dek, bid1, plain.len);
        defer sw.deinit();
        try sw.write(plain);
        _ = try sw.finish(bid1);
    }
    const benc1 = try tmp.dir.readFileAlloc(io, "dedup-1.bin", a, .limited(512 * 1024));
    defer a.free(benc1);
    const benc2 = try tmp.dir.readFileAlloc(io, "dedup-2.bin", a, .limited(512 * 1024));
    defer a.free(benc2);
    try std.testing.expectEqualSlices(u8, benc1, benc2);
    {
        const rf = try tmp.dir.openFile(io, "dedup-1.bin", .{ .mode = .read_only });
        defer rf.close(io);
        const st = try rf.stat(io);
        const bdec = try decryptZseatDeterministicBlobFromFileAlloc(a, io, rf, st.size, ring, bid1, plain.len);
        defer a.free(bdec);
        try std.testing.expectEqualSlices(u8, plain, bdec);
    }
}

test "ZS-367 decryptZseatAlloc overflow guard and BRBODY02 AES-256-GCM 128-bit per-block subkey round-trip, rotation, and tamper rejection" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    // 1. `decryptZseatAlloc` rejects overflowing `plain_len = maxInt(u64)` cleanly without panic.
    {
        const dek = ActiveKey{ .algorithm = .xchacha20_poly1305, .key_id = 1, .dek = @splat(0x21) };
        const ring = Keyring{ .primary = dek };
        var forged: [zseat_header_bytes + aead_tag_bytes]u8 = @splat(0);
        @memcpy(forged[0..8], zseat_magic);
        forged[8] = @intFromEnum(Algorithm.xchacha20_poly1305);
        std.mem.writeInt(u32, forged[12..16], 1, .little);
        std.mem.writeInt(u64, forged[40..48], std.math.maxInt(u64), .little);
        try std.testing.expectError(
            error.CorruptEncryptedEnvelope,
            decryptZseatAlloc(a, ring, hashContextTag("overflow", "test"), &forged),
        );
    }

    // 2. `BRBODY02` both `aes_256_gcm` (128-bit salt + per-block subkey) and `xchacha20_poly1305`
    //    pass round-trip, key rotation, wrong-offset AAD tamper, and ciphertext/salt tamper rejection.
    for ([_]Algorithm{ .aes_256_gcm, .xchacha20_poly1305 }) |alg| {
        const k1 = ActiveKey{ .algorithm = alg, .key_id = 1, .dek = @splat(0x55) };
        const k2 = ActiveKey{ .algorithm = alg, .key_id = 2, .dek = @splat(0x77) };
        var hist = [_]ActiveKey{k1};
        const rot_ring = Keyring{ .primary = k2, .historical = &hist };
        const bad_ring = Keyring{ .primary = .{ .algorithm = alg, .key_id = 1, .dek = @splat(0xaa) } };

        const msg = "burnish-brbody02-per-block-aead-secret-payload";
        var blk: [64 + msg.len]u8 = @splat(0);
        @memcpy(blk[0..8], "BRBODY02");
        std.mem.writeInt(u32, blk[8..12], msg.len, .little);
        @memcpy(blk[64..], msg);

        try encryptBodyBlockInPlace(io, k1, 7, 128, &blk);
        try std.testing.expect(!std.mem.eql(u8, blk[64..], msg));

        // Decrypt under rotated keyring (historical key_id=1) succeeds.
        var plain_out: [msg.len]u8 = undefined;
        try decryptBodyBlockPayload(rot_ring, 7, 128, blk[0..64], blk[64..], &plain_out);
        try std.testing.expectEqualSlices(u8, msg, &plain_out);

        // Wrong key fails closed on header MAC.
        try std.testing.expectError(error.InvalidEncryptionKey, decryptBodyBlockPayload(bad_ring, 7, 128, blk[0..64], blk[64..], &plain_out));
        // Wrong block_offset fails closed on header MAC / AAD.
        try std.testing.expectError(error.InvalidEncryptionKey, decryptBodyBlockPayload(rot_ring, 7, 192, blk[0..64], blk[64..], &plain_out));
        // Ciphertext tamper fails closed on AEAD tag.
        var tampered = blk;
        tampered[64] ^= 0x01;
        try std.testing.expectError(error.AuthenticationFailed, decryptBodyBlockPayload(rot_ring, 7, 128, tampered[0..64], tampered[64..], &plain_out));
        // Salt tamper in bytes [36..40] (now live 128-bit AES-GCM salt) fails closed.
        var tampered_salt = blk;
        tampered_salt[39] ^= 0x80;
        try std.testing.expectError(error.InvalidEncryptionKey, decryptBodyBlockPayload(rot_ring, 7, 128, tampered_salt[0..64], tampered_salt[64..], &plain_out));
    }
}

test "ZS-318 DeterministicBlobStreamWriter and decryptZseatDeterministicBlobFromFileAlloc round-trip across chunk boundaries" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const algs = [_]Algorithm{ .xchacha20_poly1305, .aes_256_gcm };
    const sizes = [_]usize{ 0, 1, 17, zseat_chunk_plain_bytes - 1, zseat_chunk_plain_bytes, zseat_chunk_plain_bytes + 1, 150 * 1024 + 17 };
    const write_steps = [_]usize{ 13, 4096, zseat_chunk_plain_bytes + 77 };

    for (algs, 0..) |alg, ai| {
        const dek = ActiveKey{
            .algorithm = alg,
            .key_id = @intCast(ai + 1),
            .dek = @splat(@as(u8, @intCast(0x31 + ai))),
        };
        const ring = Keyring{ .primary = dek };

        for (sizes, 0..) |sz, si| {
            const plain = try a.alloc(u8, sz);
            defer a.free(plain);
            for (plain, 0..) |*b, idx| b.* = @truncate(idx *% 29 + si + ai);

            const bid = dek.hmacBlobId(plain);
            const expected_disk_len = try zseatEncodedLen(plain.len);

            var fname_buf: [64]u8 = undefined;
            const fname = std.fmt.bufPrint(&fname_buf, "blob-{d}-{d}.bin", .{ ai, si }) catch unreachable;

            // Stream write in awkward chunk boundaries (crossing 64 KiB boundaries repeatedly).
            {
                const wf = try tmp.dir.createFile(io, fname, .{ .read = true, .truncate = true });
                defer wf.close(io);
                var sw = try DeterministicBlobStreamWriter.init(a, io, wf, dek, bid, plain.len);
                defer sw.deinit();

                const step = write_steps[si % write_steps.len];
                var off: usize = 0;
                while (off < plain.len) {
                    const take = @min(step, plain.len - off);
                    try sw.write(plain[off .. off + take]);
                    off += take;
                }
                const disk_len = try sw.finish(bid);
                try std.testing.expectEqual(expected_disk_len, disk_len);
            }

            // Streaming file decrypt matches plaintext, including under key rotation (`historical` key).
            {
                const rf = try tmp.dir.openFile(io, fname, .{ .mode = .read_only });
                defer rf.close(io);
                const st = try rf.stat(io);
                const dec = try decryptZseatDeterministicBlobFromFileAlloc(a, io, rf, st.size, ring, bid, plain.len);
                defer a.free(dec);
                try std.testing.expectEqualSlices(u8, plain, dec);

                var hist = [_]ActiveKey{dek};
                const rot_ring = Keyring{
                    .primary = .{ .algorithm = alg, .key_id = 99, .dek = @splat(0xee) },
                    .historical = &hist,
                };
                const dec_rot = try decryptZseatDeterministicBlobFromFileAlloc(a, io, rf, st.size, rot_ring, bid, plain.len);
                defer a.free(dec_rot);
                try std.testing.expectEqualSlices(u8, plain, dec_rot);
            }
        }

        // Wrong `blob_id` fails closed in `finish()`.
        {
            const wf = try tmp.dir.createFile(io, "bad-digest.bin", .{ .read = true, .truncate = true });
            defer wf.close(io);
            const payload = "streaming-tamper-check";
            var bad_bid = dek.hmacBlobId(payload);
            bad_bid[0] ^= 0xff;
            var sw = try DeterministicBlobStreamWriter.init(a, io, wf, dek, bad_bid, payload.len);
            defer sw.deinit();
            try sw.write(payload);
            try std.testing.expectError(error.CorruptEncryptedEnvelope, sw.finish(bad_bid));
        }
    }
}

test "ZS-355 ZseatStreamWriter and ZseatStreamReader stream BREAT001 across exact chunk boundaries and fail closed" {
    const a = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const algs = [_]Algorithm{ .xchacha20_poly1305, .aes_256_gcm };
    const sizes = [_]usize{ 0, 1, 17, zseat_chunk_plain_bytes - 1, zseat_chunk_plain_bytes, zseat_chunk_plain_bytes + 1, 2 * zseat_chunk_plain_bytes, 2 * zseat_chunk_plain_bytes + 33 };
    const write_steps = [_]usize{ 11, 4096, zseat_chunk_plain_bytes, zseat_chunk_plain_bytes + 77 };
    const ctx = hashContextTag("shard.ckpt", "shard-101");

    // Verify >4 GiB / >512 MiB framing arithmetic never overflows u64.
    const five_gib: u64 = 5 * 1024 * 1024 * 1024;
    const five_gib_disk = try zseatEncodedLen(five_gib);
    try std.testing.expect(five_gib_disk > five_gib);

    for (algs, 0..) |alg, ai| {
        const dek = ActiveKey{
            .algorithm = alg,
            .key_id = @intCast(ai + 1),
            .dek = @splat(@as(u8, @intCast(0x41 + ai))),
        };
        const ring = Keyring{ .primary = dek };

        for (sizes, 0..) |sz, si| {
            const plain = try a.alloc(u8, sz);
            defer a.free(plain);
            for (plain, 0..) |*b, idx| b.* = @truncate(idx *% 37 + si + ai);

            var fname_buf: [64]u8 = undefined;
            const fname = std.fmt.bufPrint(&fname_buf, "zstream-{d}-{d}.bin", .{ ai, si }) catch unreachable;

            {
                const wf = try tmp.dir.createFile(io, fname, .{ .read = true, .truncate = true });
                defer wf.close(io);
                var sw = try ZseatStreamWriter.init(a, io, wf, dek, ctx);
                defer sw.deinit();
                const step = write_steps[si % write_steps.len];
                var off: usize = 0;
                while (off < plain.len) {
                    const take = @min(step, plain.len - off);
                    try sw.write(plain[off .. off + take]);
                    off += take;
                }
                const disk_len = try sw.finish();
                try std.testing.expectEqual(try zseatEncodedLen(plain.len), disk_len);
            }

            // 1. Cross-verify exact wire compatibility with in-memory `decryptZseatAlloc`.
            {
                const rf = try tmp.dir.openFile(io, fname, .{ .mode = .read_only });
                defer rf.close(io);
                const st = try rf.stat(io);
                const enc = try a.alloc(u8, @intCast(st.size));
                defer a.free(enc);
                try std.testing.expectEqual(enc.len, try rf.readPositionalAll(io, enc, 0));
                const dec_mem = try decryptZseatAlloc(a, ring, ctx, enc);
                defer a.free(dec_mem);
                try std.testing.expectEqualSlices(u8, plain, dec_mem);

                // 2. Stream back via `ZseatStreamReader` with small unaligned reads.
                var sr = try ZseatStreamReader.initRandom(a, io, rf, st.size, ring, ctx, null);
                defer sr.deinit();
                try std.testing.expectEqual(@as(u64, plain.len), sr.plain_len);
                var out: std.ArrayList(u8) = .empty;
                defer out.deinit(a);
                var scratch: [1009]u8 = undefined;
                while (true) {
                    const n = try sr.read(&scratch);
                    if (n == 0) break;
                    try out.appendSlice(a, scratch[0..n]);
                }
                try sr.finish();
                try std.testing.expectEqualSlices(u8, plain, out.items);
            }
        }

        // Plaintext downgrade, wrong context, and bit-flip tamper fail closed.
        {
            const pf = try tmp.dir.createFile(io, "plain.bin", .{ .read = true, .truncate = true });
            defer pf.close(io);
            try pf.writePositionalAll(io, "BRSHARD4-plaintext-not-encrypted", 0);
            try std.testing.expectError(
                error.PlaintextFileInEncryptedStore,
                ZseatStreamReader.initRandom(a, io, pf, 32, ring, ctx, null),
            );
        }
        {
            const fname = if (ai == 0) "zstream-0-4.bin" else "zstream-1-4.bin";
            const rf = try tmp.dir.openFile(io, fname, .{ .mode = .read_only });
            defer rf.close(io);
            const st = try rf.stat(io);
            var sr_bad_ctx = try ZseatStreamReader.initRandom(a, io, rf, st.size, ring, hashContextTag("shard.ckpt", "wrong"), null);
            defer sr_bad_ctx.deinit();
            var buf: [64]u8 = undefined;
            try std.testing.expectError(error.AuthenticationFailed, sr_bad_ctx.read(&buf));
        }
    }
}
