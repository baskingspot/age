//! The `X25519` recipient and identity.
//!
//! The identity is 32 bytes written as uppercase Bech32 with HRP
//! `AGE-SECRET-KEY-`; the recipient is its X25519 public key written with
//! HRP `age`. A stanza carries an ephemeral share and the file key sealed
//! under a key derived from the shared secret, the share, and the recipient.

const std = @import("std");
const Hkdf = std.crypto.kdf.hkdf.HkdfSha256;
const mem = std.mem;
const Allocator = mem.Allocator;
const testing = std.testing;

const crypto = @import("crypto");
const x25519 = crypto.x25519;
const stdx = @import("stdx");
const base64 = stdx.base64.standard_no_pad;

const format = @import("format.zig");
const keytext = @import("keytext.zig");
const keywrap = @import("keywrap.zig");

/// An X25519 public key.
pub const PublicKey = crypto.x25519.PublicKey;
/// An X25519 secret scalar.
pub const SecretKey = crypto.x25519.SecretKey;
/// An X25519 shared secret.
pub const SharedSecret = crypto.x25519.SharedSecret;

const label = "age-encryption.org/v1/X25519";
const identity_hrp = "AGE-SECRET-KEY-";
const recipient_hrp = "age";
const share_chars = base64.encodedLen(@sizeOf(PublicKey));

const salt_len = 2 * @sizeOf(PublicKey);

fn deriveKey(
    shared: SharedSecret,
    share: PublicKey,
    recipient: PublicKey,
) keywrap.Key {
    var salt: [salt_len]u8 = undefined;
    @memcpy(salt[0..@sizeOf(PublicKey)], &share);
    @memcpy(salt[@sizeOf(PublicKey)..], &recipient);
    const prk = Hkdf.extract(&salt, &shared);
    var key: keywrap.Key = undefined;
    Hkdf.expand(&key, label, prk);
    return key;
}

/// An X25519 secret key and its public key.
pub const Identity = struct {
    secret: SecretKey,
    public: PublicKey,

    pub const Error = error{ CryptoFailed, InvalidKey };

    pub fn fromSecret(secret: SecretKey) Error!Identity {
        var key = x25519.privateKeyFromSecret(&secret) catch return error.CryptoFailed;
        defer x25519.freeKey(&key);
        const public = x25519.rawPublicKeyFromPrivate(&key) catch return error.CryptoFailed;
        return .{ .secret = secret, .public = public };
    }

    pub fn generate() Error!Identity {
        var secret: SecretKey = undefined;
        crypto.entropy.fill(&secret);
        return fromSecret(secret);
    }

    pub fn parse(text: []const u8) error{InvalidKey}!Identity {
        var secret: SecretKey = undefined;
        _ = keytext.decode(identity_hrp, &secret, text) catch return error.InvalidKey;
        return fromSecret(secret) catch return error.InvalidKey;
    }

    pub fn encode(self: *const Identity, dest: []u8) error{NoSpaceLeft}![]u8 {
        return keytext.encode(dest, identity_hrp, &self.secret);
    }

    pub fn recipient(self: *const Identity) Recipient {
        return .{ .key = self.public };
    }

    pub fn clear(self: *Identity) void {
        std.crypto.secureZero(u8, &self.secret);
    }

    /// Try the stanzas. Returns `null` when none is addressed to this
    /// identity, and `error.InvalidStanza` for a malformed X25519 stanza.
    pub fn unwrap(
        self: *const Identity,
        stanzas: []const format.Stanza,
    ) error{ InvalidStanza, CryptoFailed }!?keywrap.FileKey {
        for (stanzas) |stanza| {
            if (!mem.eql(u8, stanza.type, "X25519")) continue;
            if (try self.unwrapOne(stanza)) |file_key| return file_key;
        }
        return null;
    }

    fn unwrapOne(
        self: *const Identity,
        stanza: format.Stanza,
    ) error{ InvalidStanza, CryptoFailed }!?keywrap.FileKey {
        if (stanza.args.len != 1) return error.InvalidStanza;
        var share: PublicKey = undefined;
        const decoded = base64.decode(&share, stanza.args[0]) catch return error.InvalidStanza;
        if (decoded.len != share.len) return error.InvalidStanza;
        if (stanza.body.len != keywrap.wrapped_len) return error.InvalidStanza;

        var ours = x25519.privateKeyFromSecret(&self.secret) catch return error.CryptoFailed;
        defer x25519.freeKey(&ours);
        var peer = x25519.publicKeyFromRaw(&share) catch return error.InvalidStanza;
        defer x25519.freeKey(&peer);
        var shared: SharedSecret = undefined;
        defer std.crypto.secureZero(u8, &shared);
        x25519.sharedSecretDerive(&ours, &peer, &shared) catch |err| switch (err) {
            error.IdentityElement => return error.InvalidStanza,
            else => return error.CryptoFailed,
        };
        var key = deriveKey(shared, share, self.public);
        defer std.crypto.secureZero(u8, &key);
        const file_key = keywrap.open(key, stanza.body) catch return null;
        return file_key;
    }
};

/// An X25519 public key.
pub const Recipient = struct {
    key: PublicKey,

    pub fn parse(text: []const u8) error{InvalidKey}!Recipient {
        var key: PublicKey = undefined;
        _ = keytext.decode(recipient_hrp, &key, text) catch return error.InvalidKey;
        return .{ .key = key };
    }

    pub fn encode(self: *const Recipient, dest: []u8) error{NoSpaceLeft}![]u8 {
        return keytext.encode(dest, recipient_hrp, &self.key);
    }

    /// Wrap `file_key` into one X25519 stanza. The stanza is allocated from
    /// `arena`; the caller frees the arena.
    pub fn wrap(
        self: *const Recipient,
        arena: Allocator,
        file_key: keywrap.FileKey,
    ) error{ CryptoFailed, OutOfMemory }!format.Stanza {
        var ephemeral: SecretKey = undefined;
        crypto.entropy.fill(&ephemeral);
        var ours = x25519.privateKeyFromSecret(&ephemeral) catch return error.CryptoFailed;
        defer x25519.freeKey(&ours);
        const share = x25519.rawPublicKeyFromPrivate(&ours) catch return error.CryptoFailed;
        var peer = x25519.publicKeyFromRaw(&self.key) catch return error.CryptoFailed;
        defer x25519.freeKey(&peer);
        var shared: SharedSecret = undefined;
        defer std.crypto.secureZero(u8, &shared);
        x25519.sharedSecretDerive(&ours, &peer, &shared) catch return error.CryptoFailed;
        var key = deriveKey(shared, share, self.key);
        defer std.crypto.secureZero(u8, &key);

        const args = try arena.alloc([]const u8, 1);
        errdefer arena.free(args);
        const share_text = try arena.alloc(u8, share_chars);
        errdefer arena.free(share_text);
        _ = base64.encode(share_text, &share);
        args[0] = share_text;
        var wrapped: keywrap.Key = undefined;
        keywrap.sealInto(key, file_key, &wrapped) catch return error.CryptoFailed;
        const body = try arena.alloc(u8, keywrap.wrapped_len);
        @memcpy(body, &wrapped);
        return .{ .type = "X25519", .args = args, .body = body };
    }
};

test "identity and recipient text round-trip" {
    const secret: SecretKey = @splat(0x42);
    const id = try Identity.fromSecret(secret);
    var id_buf: [80]u8 = undefined;
    const id_text = try id.encode(&id_buf);
    const parsed = try Identity.parse(id_text);
    try testing.expectEqualSlices(u8, &id.secret, &parsed.secret);

    var rec_buf: [80]u8 = undefined;
    const rec_text = try id.recipient().encode(&rec_buf);
    const rec = try Recipient.parse(rec_text);
    try testing.expectEqualSlices(u8, &id.public, &rec.key);
}
