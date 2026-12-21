//! age file encryption in Zig: X25519, mlkem768x25519, and scrypt
//! recipients, the STREAM payload, and ASCII armor, as a sans-I/O library
//! with a CLI on top.
//!
//! The format is specified at https://age-encryption.org/v1, with the
//! reference implementation at https://github.com/FiloSottile/age.
//!
//! `Encryptor` and `Decryptor` stream a whole age file over a `std.Io`
//! reader and writer. `format`, `stream`, and `armor` are the layers below
//! them: parse and marshal the header, encrypt or decrypt one payload, and
//! wrap the bytes in PEM. Every layer takes caller-owned readers, writers,
//! and buffers.

const std = @import("std");
const secureZero = std.crypto.secureZero;
const ArenaAllocator = std.heap.ArenaAllocator;
const Io = std.Io;
const mem = std.mem;
const Allocator = mem.Allocator;
const testing = std.testing;

const crypto = @import("crypto");

pub const armor = @import("armor.zig");
pub const format = @import("format.zig");
pub const hybrid = @import("hybrid.zig");
pub const keywrap = @import("keywrap.zig");
/// The symmetric file key every recipient stanza wraps.
pub const FileKey = keywrap.FileKey;
/// A 32-byte symmetric key.
pub const Key = keywrap.Key;
pub const scrypt = @import("scrypt.zig");
pub const stream = @import("stream.zig");
pub const x25519 = @import("x25519.zig");

/// A recipient: somewhere the file key can be wrapped.
pub const Recipient = union(enum) {
    x25519: x25519.Recipient,
    hybrid: hybrid.Recipient,
    scrypt: scrypt.Recipient,

    pub const Error = error{ InvalidKey, IncompatibleRecipients, OutOfMemory };

    /// Parse `age1...` or `age1pq...` recipient text.
    pub fn parse(text: []const u8) Error!Recipient {
        if (mem.startsWith(u8, text, "age1pq")) {
            return .{ .hybrid = try .parse(text) };
        }
        return .{ .x25519 = try .parse(text) };
    }
};

/// An identity: something that can unwrap a file key.
pub const Identity = union(enum) {
    x25519: x25519.Identity,
    hybrid: hybrid.Identity,
    scrypt: scrypt.Identity,

    pub const Error = error{InvalidKey} || x25519.CryptoError || hybrid.CryptoError;

    pub const UnwrapError = error{ InvalidStanza, EmptyPassword } ||
        x25519.CryptoError || hybrid.X25519Error || scrypt.CryptoError;

    /// Parse `AGE-SECRET-KEY-1...` or `AGE-SECRET-KEY-PQ-1...` identity text.
    pub fn parse(text: []const u8) Error!Identity {
        if (mem.startsWith(u8, text, "AGE-SECRET-KEY-PQ-")) {
            return .{ .hybrid = try .parse(text) };
        }
        return .{ .x25519 = try .parse(text) };
    }

    pub fn clear(self: *Identity) void {
        switch (self.*) {
            .x25519 => |*id| id.clear(),
            .hybrid => |*id| id.clear(),
            .scrypt => {},
        }
    }

    /// Write the corresponding recipient text into `dest`. A passphrase
    /// identity has no recipient.
    pub fn encodeRecipient(
        self: *const Identity,
        dest: []u8,
    ) error{ NoSpaceLeft, Unsupported }![]u8 {
        return switch (self.*) {
            .x25519 => |*id| id.recipient().encode(dest),
            .hybrid => |*id| id.recipient().encode(dest),
            .scrypt => error.Unsupported,
        };
    }
};

/// Errors a recipient can return while wrapping the file key.
pub const WrapError = error{ OutOfMemory, EmptyPassword, AeadFailed } ||
    x25519.CryptoError || hybrid.CryptoError || scrypt.CryptoError;

fn wrapRecipient(
    recipient: *const Recipient,
    arena: Allocator,
    gpa: Allocator,
    file_key: FileKey,
) WrapError!format.Stanza {
    return switch (recipient.*) {
        .x25519 => |*r| r.wrap(arena, file_key),
        .hybrid => |*r| r.wrap(arena, file_key),
        .scrypt => |*r| r.wrap(arena, gpa, file_key),
    };
}

fn unwrapIdentity(
    identity: *const Identity,
    gpa: Allocator,
    stanzas: []const format.Stanza,
) Identity.UnwrapError!?FileKey {
    return switch (identity.*) {
        .x25519 => |*id| id.unwrap(stanzas),
        .hybrid => |*id| id.unwrap(stanzas),
        .scrypt => |*id| id.unwrap(gpa, stanzas),
    };
}

fn checkRecipients(
    recipients: []const Recipient,
) error{ IncompatibleRecipients, NoRecipients }!void {
    if (recipients.len == 0) return error.NoRecipients;
    if (recipients.len == 1) return;
    const first = recipients[0];
    const first_pq = first == .hybrid;
    const first_scrypt = first == .scrypt;
    if (first_scrypt) return error.IncompatibleRecipients;
    for (recipients[1..]) |r| {
        if ((r == .hybrid) != first_pq or r == .scrypt) return error.IncompatibleRecipients;
    }
}

/// Streams an age file to a writer, header first. `finish` writes the final
/// payload chunk.
pub const Encryptor = struct {
    pub const Error = stream.Encryptor.Error;
    pub const InitError = error{
        NoRecipients,
        IncompatibleRecipients,
        InvalidHeader,
        OutOfMemory,
        EmptyPassword,
        AeadFailed,
    } || x25519.CryptoError || hybrid.CryptoError || scrypt.CryptoError || Io.Writer.Error;

    inner: stream.Encryptor,

    /// Write the header and nonce to `writer`. `gpa` backs temporary header
    /// construction and scrypt scratch; nothing allocated from it survives
    /// the call.
    pub fn initInto(
        self: *Encryptor,
        gpa: Allocator,
        writer: *Io.Writer,
        recipients: []const Recipient,
    ) InitError!void {
        try checkRecipients(recipients);
        var arena_state: ArenaAllocator = .init(gpa);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        var file_key: FileKey = undefined;
        crypto.entropy.fill(&file_key);
        defer secureZero(u8, &file_key);

        var stanzas: std.ArrayList(format.Stanza) = .empty;
        for (recipients) |*recipient| {
            const stanza = try wrapRecipient(recipient, arena, gpa, file_key);
            try stanzas.append(arena, stanza);
        }
        const header = try format.encode(arena, file_key, stanzas.items);
        try writer.writeAll(header);

        var nonce: stream.Nonce = undefined;
        crypto.entropy.fill(&nonce);
        try writer.writeAll(&nonce);
        var payload_key = stream.deriveKey(file_key, nonce);
        defer secureZero(u8, &payload_key);
        try self.inner.initInto(writer, payload_key);
    }

    pub fn init(
        gpa: Allocator,
        writer: *Io.Writer,
        recipients: []const Recipient,
    ) InitError!Encryptor {
        var self: Encryptor = undefined;
        try self.initInto(gpa, writer, recipients);
        return self;
    }

    pub fn writeAll(self: *Encryptor, bytes: []const u8) Error!void {
        return self.inner.writeAll(bytes);
    }

    pub fn finish(self: *Encryptor) Error!void {
        return self.inner.finish();
    }

    pub fn deinit(self: *Encryptor) void {
        self.inner.deinit();
        self.* = undefined;
    }
};

/// Streams an age file from a reader: parses and authenticates the header,
/// recovers the file key, then yields plaintext.
pub const Decryptor = struct {
    pub const InitError = error{
        InvalidHeader,
        InvalidStanza,
        NoMatch,
        BadMac,
        OutOfMemory,
        ReadFailed,
        EmptyPassword,
        AeadFailed,
        EndOfStream,
    } || x25519.CryptoError || hybrid.X25519Error || scrypt.CryptoError;
    pub const ReadError = stream.Decryptor.Error;

    inner: stream.Decryptor,

    /// Read and authenticate the header, then prepare to decrypt the payload.
    /// `gpa` backs the temporary header and scrypt scratch; nothing allocated
    /// from it survives the call.
    pub fn initInto(
        self: *Decryptor,
        gpa: Allocator,
        reader: *Io.Reader,
        identities: []const Identity,
    ) InitError!void {
        const header_bytes = try format.readHeader(gpa, reader);
        defer gpa.free(header_bytes);
        var parsed = try format.parse(gpa, header_bytes);
        defer parsed.header.deinit();

        var file_key: ?FileKey = null;
        for (identities) |*identity| {
            const result = try unwrapIdentity(identity, gpa, parsed.header.stanzas);
            if (result) |key| {
                file_key = key;
                break;
            }
        }
        if (file_key == null) return error.NoMatch;
        var key = file_key.?;
        defer secureZero(u8, &key);

        if (!format.verifyMac(key, &parsed.header)) return error.BadMac;

        var nonce: stream.Nonce = undefined;
        try reader.readSliceAll(&nonce);
        var payload_key = stream.deriveKey(key, nonce);
        defer secureZero(u8, &payload_key);
        try self.inner.initInto(reader, payload_key);
    }

    pub fn init(
        gpa: Allocator,
        reader: *Io.Reader,
        identities: []const Identity,
    ) InitError!Decryptor {
        var self: Decryptor = undefined;
        try self.initInto(gpa, reader, identities);
        return self;
    }

    pub fn read(self: *Decryptor, dest: []u8) ReadError!usize {
        return self.inner.read(dest);
    }

    pub fn deinit(self: *Decryptor) void {
        self.inner.deinit();
        self.* = undefined;
    }
};

test "encrypt through armor and decrypt" {
    const gpa = testing.allocator;
    const secret: x25519.SecretKey = @splat(0x11);
    const id: x25519.Identity = try .fromSecret(secret);
    const recipients = [_]Recipient{.{ .x25519 = id.recipient() }};
    const identities = [_]Identity{.{ .x25519 = id }};

    var armored: Io.Writer.Allocating = .init(gpa);
    defer armored.deinit();
    var arm: armor.Writer = .init(&armored.writer);
    var enc: Encryptor = try .init(gpa, arm.interface(), &recipients);
    defer enc.deinit();
    try enc.writeAll("hello armor world");
    try enc.finish();
    try arm.finish();

    var input: Io.Reader = .fixed(armored.written());
    var dec_armor: armor.Decoder = .init(&input);
    var dec: Decryptor = try .init(gpa, dec_armor.interface(), &identities);
    defer dec.deinit();
    var buf: [64]u8 = undefined;
    var total: usize = 0;
    while (true) {
        const n = try dec.read(buf[total..]);
        if (n == 0) break;
        total += n;
    }
    try testing.expectEqualStrings("hello armor world", buf[0..total]);
}

test "hybrid and scrypt recipients round-trip" {
    const gpa = testing.allocator;
    const hybrid_id: hybrid.Identity = try .fromSecret(@as(hybrid.Seed, @splat(0x33)));
    const hybrid_recipients = [_]Recipient{.{ .hybrid = hybrid_id.recipient() }};
    const hybrid_identities = [_]Identity{.{ .hybrid = hybrid_id }};
    try roundTrip(gpa, &hybrid_recipients, &hybrid_identities, "hybrid payload");

    const scrypt_recipients = [_]Recipient{.{
        .scrypt = .{ .password = "hunter2", .work_factor = 10 },
    }};
    const scrypt_identities = [_]Identity{.{
        .scrypt = .{ .password = "hunter2" },
    }};
    try roundTrip(gpa, &scrypt_recipients, &scrypt_identities, "scrypt payload");
}

fn roundTrip(
    gpa: Allocator,
    recipients: []const Recipient,
    identities: []const Identity,
    plaintext: []const u8,
) !void {
    var ciphertext: Io.Writer.Allocating = .init(gpa);
    defer ciphertext.deinit();
    var enc: Encryptor = try .init(gpa, &ciphertext.writer, recipients);
    defer enc.deinit();
    try enc.writeAll(plaintext);
    try enc.finish();

    var input: Io.Reader = .fixed(ciphertext.written());
    var dec: Decryptor = try .init(gpa, &input, identities);
    defer dec.deinit();
    var buf: [128]u8 = undefined;
    var total: usize = 0;
    while (true) {
        const n = try dec.read(buf[total..]);
        if (n == 0) break;
        total += n;
    }
    try testing.expectEqualStrings(plaintext, buf[0..total]);
}

test {
    _ = format;
    _ = stream;
    _ = armor;
    _ = x25519;
    _ = hybrid;
    _ = scrypt;
    _ = keywrap;
    _ = testing;
}
