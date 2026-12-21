//! The `mlkem768x25519` (X-Wing) recipient and identity.
//!
//! The identity is 32 bytes written as uppercase Bech32 with HRP
//! `AGE-SECRET-KEY-PQ-`; the recipient is the 1216-byte MLKEM768-X25519
//! public key written with HRP `age1pq`. A stanza carries the HPKE
//! encapsulated key and the file key sealed by HPKE base mode with
//! HKDF-SHA-256 and ChaCha20-Poly1305.

const std = @import("std");
const secureZero = std.crypto.secureZero;
const mem = std.mem;
const Allocator = mem.Allocator;
const testing = std.testing;

const crypto = @import("crypto");
const hpke = crypto.hpke;
const suite = hpke.Suite.mlkem768x25519;
const x25519 = crypto.x25519;
const stdx = @import("stdx");
const base64 = stdx.base64.standard_no_pad;

const format = @import("format.zig");
const keytext = @import("keytext.zig");
const keywrap = @import("keywrap.zig");

/// A 32-byte X-Wing secret seed.
pub const Seed = [32]u8;
/// Errors from HPKE.
pub const CryptoError = hpke.Error;
/// Errors from the X25519 primitive.
pub const X25519Error = x25519.Error;
/// Errors from unwrapping an mlkem768x25519 stanza.
pub const UnwrapError = error{InvalidStanza} || X25519Error;
/// Errors from wrapping a file key to an mlkem768x25519 recipient.
pub const WrapError = error{OutOfMemory} || CryptoError;

const label = "age-encryption.org/mlkem768x25519";
const identity_hrp = "AGE-SECRET-KEY-PQ-";
const recipient_hrp = "age1pq";
const public_len = suite.publicKeyLen();
const enc_len = suite.encLen();
const sealed_len = @sizeOf(keywrap.FileKey) + crypto.aead.tag_len;
const x25519_tail = @sizeOf(x25519.PublicKey);

/// An X-Wing identity: a 32-byte seed and its derived public key.
pub const Identity = struct {
    secret: Seed,
    public: [public_len]u8,

    pub const Error = CryptoError || error{InvalidKey};

    pub fn fromSecret(secret: Seed) Error!Identity {
        var self: Identity = .{ .secret = secret, .public = undefined };
        _ = try hpke.kem.publicFromSecret(suite, &self.secret, &self.public);
        return self;
    }

    pub fn generate() Error!Identity {
        var secret: Seed = undefined;
        crypto.entropy.fill(&secret);
        return fromSecret(secret);
    }

    pub fn parse(text: []const u8) Error!Identity {
        var secret: Seed = undefined;
        _ = keytext.decode(identity_hrp, &secret, text) catch return error.InvalidKey;
        const identity = try fromSecret(secret);
        return identity;
    }

    pub fn encode(self: *const Identity, dest: []u8) error{NoSpaceLeft}![]u8 {
        return keytext.encode(dest, identity_hrp, &self.secret);
    }

    pub fn recipient(self: *const Identity) Recipient {
        return .{ .key = self.public };
    }

    pub fn clear(self: *Identity) void {
        secureZero(u8, &self.secret);
    }

    pub fn unwrap(
        self: *const Identity,
        stanzas: []const format.Stanza,
    ) UnwrapError!?keywrap.FileKey {
        for (stanzas) |stanza| {
            if (!mem.eql(u8, stanza.type, "mlkem768x25519")) continue;
            if (try self.unwrapOne(stanza)) |file_key| return file_key;
        }
        return null;
    }

    fn unwrapOne(
        self: *const Identity,
        stanza: format.Stanza,
    ) UnwrapError!?keywrap.FileKey {
        if (stanza.args.len != 1) return error.InvalidStanza;
        var enc: [enc_len]u8 = undefined;
        const decoded = base64.decode(&enc, stanza.args[0]) catch return error.InvalidStanza;
        if (decoded.len != enc.len) return error.InvalidStanza;
        if (stanza.body.len != sealed_len) return error.InvalidStanza;
        try validateX25519Part(&enc);

        var plaintext: keywrap.FileKey = undefined;
        _ = hpke.openBase(
            suite,
            &self.secret,
            &enc,
            label,
            "",
            stanza.body,
            &plaintext,
        ) catch return null;
        return plaintext;
    }
};

/// Reject an encapsulated key whose X25519 point is low-order before HPKE
/// decapsulation collapses that failure into a generic one.
fn validateX25519Part(enc: *const [enc_len]u8) X25519Error!void {
    const tail: *const [x25519_tail]u8 = enc[enc_len - x25519_tail ..][0..x25519_tail];
    const probe_secret: x25519.SecretKey = @splat(1);
    var ours = try x25519.privateKeyFromSecret(&probe_secret);
    defer x25519.freeKey(&ours);
    var peer = try x25519.publicKeyFromRaw(tail);
    defer x25519.freeKey(&peer);
    var shared: x25519.SharedSecret = undefined;
    defer secureZero(u8, &shared);
    try x25519.sharedSecretDerive(&ours, &peer, &shared);
}

/// An X-Wing public key.
pub const Recipient = struct {
    key: [public_len]u8,

    pub fn parse(text: []const u8) error{InvalidKey}!Recipient {
        var key: [public_len]u8 = undefined;
        _ = keytext.decode(recipient_hrp, &key, text) catch return error.InvalidKey;
        return .{ .key = key };
    }

    pub fn encode(self: *const Recipient, dest: []u8) error{NoSpaceLeft}![]u8 {
        return keytext.encode(dest, recipient_hrp, &self.key);
    }

    /// Wrap `file_key` into one mlkem768x25519 stanza. The stanza is
    /// allocated from `arena`; the caller frees the arena.
    pub fn wrap(
        self: *const Recipient,
        arena: Allocator,
        file_key: keywrap.FileKey,
    ) WrapError!format.Stanza {
        var enc: [enc_len]u8 = undefined;
        var sealed_bytes: [sealed_len]u8 = undefined;
        const sealed = try hpke.sealBase(
            suite,
            &self.key,
            label,
            "",
            &file_key,
            &enc,
            &sealed_bytes,
        );

        const enc_chars = base64.encodedLen(enc.len);
        const args = try arena.alloc([]const u8, 1);
        errdefer arena.free(args);
        const enc_text = try arena.alloc(u8, enc_chars);
        errdefer arena.free(enc_text);
        _ = base64.encode(enc_text, sealed.enc);
        args[0] = enc_text;
        const body = try arena.alloc(u8, sealed_len);
        @memcpy(body, sealed.ciphertext);
        return .{ .type = "mlkem768x25519", .args = args, .body = body };
    }
};

test "hybrid key text round-trip" {
    const secret: Seed = @splat(0x24);
    const id: Identity = try .fromSecret(secret);
    var id_buf: [96]u8 = undefined;
    const id_text = try id.encode(&id_buf);
    const parsed: Identity = try .parse(id_text);
    try testing.expectEqualSlices(u8, &id.secret, &parsed.secret);

    var rec_buf: [2000]u8 = undefined;
    const rec_text = try id.recipient().encode(&rec_buf);
    const rec: Recipient = try .parse(rec_text);
    try testing.expectEqualSlices(u8, &id.public, &rec.key);
}
