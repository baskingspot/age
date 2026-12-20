//! Wrapping and unwrapping the 16-byte file key under a 256-bit key.
//!
//! Every recipient stanza carries the file key sealed with ChaCha20-Poly1305
//! under a purpose-derived key and twelve zero bytes of nonce. The key is
//! fresh per stanza, so the fixed nonce is safe.

const std = @import("std");
const mem = std.mem;
const testing = std.testing;

const crypto = @import("crypto");
const aead = crypto.aead;

/// The symmetric key every file is encrypted under, wrapped per recipient.
pub const FileKey = [16]u8;
pub const Key = [32]u8;

/// The file key plus the Poly1305 tag.
pub const wrapped_len = @sizeOf(Key);
const file_key_len = @sizeOf(FileKey);

const Nonce = [aead.nonce_len]u8;

/// Seal `file_key` into a caller buffer of 32 bytes.
pub fn sealInto(key: Key, file_key: FileKey, out: *Key) error{AeadFailed}!void {
    var secret = key;
    defer std.crypto.secureZero(u8, &secret);
    var ctx = aead.init(.chacha20_poly1305, &secret) catch return error.AeadFailed;
    defer aead.deinit(&ctx);
    const nonce: Nonce = @splat(0);
    var tag: aead.Tag = undefined;
    aead.encrypt(
        &ctx,
        out[0..file_key.len],
        &tag,
        &file_key,
        "",
        &nonce,
    ) catch return error.AeadFailed;
    @memcpy(out[file_key.len..], &tag);
}

/// Open a 32-byte wrapped file key. Returns `error.AeadFailed` when the key
/// is wrong or the body is malformed. `body` must be exactly 32 bytes.
pub fn open(key: Key, body: []const u8) error{AeadFailed}!FileKey {
    var secret = key;
    defer std.crypto.secureZero(u8, &secret);
    if (body.len != wrapped_len) return error.AeadFailed;
    var ctx = aead.init(.chacha20_poly1305, &secret) catch return error.AeadFailed;
    defer aead.deinit(&ctx);
    const nonce: Nonce = @splat(0);
    var tag: aead.Tag = undefined;
    @memcpy(&tag, body[file_key_len..]);
    var file_key: FileKey = undefined;
    errdefer std.crypto.secureZero(u8, mem.asBytes(&file_key));
    aead.decrypt(
        &ctx,
        &file_key,
        body[0..file_key_len],
        &tag,
        "",
        &nonce,
    ) catch return error.AeadFailed;
    return file_key;
}

test "seal and open round-trip" {
    const key: Key = @splat(0x7a);
    const file_key: FileKey = "YELLOW SUBMARINE".*;
    var out: Key = undefined;
    try sealInto(key, file_key, &out);
    const opened = try open(key, &out);
    try testing.expectEqualSlices(u8, &file_key, &opened);
}

test "open rejects a wrong key" {
    const key: Key = @splat(0x7a);
    const wrong: Key = @splat(0x7b);
    const file_key: FileKey = "YELLOW SUBMARINE".*;
    var out: Key = undefined;
    try sealInto(key, file_key, &out);
    try testing.expectError(error.AeadFailed, open(wrong, &out));
}
