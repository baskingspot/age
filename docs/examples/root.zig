//! The guide's examples, compiled and run with the module's own test suite.
//! A guide page cannot show code that does not build.

const std = @import("std");
const Io = std.Io;
const testing = std.testing;

const age = @import("age");

test "encrypt and decrypt to an X25519 identity" {
    const gpa = testing.allocator;
    const secret: age.x25519.SecretKey = @splat(0x42);
    const identity: age.x25519.Identity = try .fromSecret(secret);
    const recipients = [_]age.Recipient{.{ .x25519 = identity.recipient() }};
    const identities = [_]age.Identity{.{ .x25519 = identity }};

    var ciphertext: Io.Writer.Allocating = .init(gpa);
    defer ciphertext.deinit();
    var enc: age.Encryptor = try .init(gpa, &ciphertext.writer, &recipients);
    defer enc.deinit();
    try enc.writeAll("the quick brown fox");
    try enc.finish();

    var input: Io.Reader = .fixed(ciphertext.written());
    var dec: age.Decryptor = try .init(gpa, &input, &identities);
    defer dec.deinit();
    var plain: [64]u8 = undefined;
    const n = try dec.read(&plain);
    try testing.expectEqualStrings("the quick brown fox", plain[0..n]);
}

test "key text uses Bech32" {
    const secret: age.x25519.SecretKey = @splat(0x24);
    const identity: age.x25519.Identity = try .fromSecret(secret);
    var id_buf: [80]u8 = undefined;
    const id_text = try identity.encode(&id_buf);
    _ = try age.Identity.parse(id_text);

    var rec_buf: [80]u8 = undefined;
    const rec_text = try identity.recipient().encode(&rec_buf);
    _ = try age.Recipient.parse(rec_text);
}

test "armored files stream through the armor writer" {
    const gpa = testing.allocator;
    const secret: age.x25519.SecretKey = @splat(0x55);
    const identity: age.x25519.Identity = try .fromSecret(secret);
    const recipients = [_]age.Recipient{.{ .x25519 = identity.recipient() }};
    const identities = [_]age.Identity{.{ .x25519 = identity }};

    var armored: Io.Writer.Allocating = .init(gpa);
    defer armored.deinit();
    var arm: age.armor.Writer = .init(&armored.writer);
    var enc: age.Encryptor = try .init(gpa, arm.interface(), &recipients);
    defer enc.deinit();
    try enc.writeAll("armored payload");
    try enc.finish();
    try arm.finish();

    var input: Io.Reader = .fixed(armored.written());
    var armor_decoder: age.armor.Decoder = .init(&input);
    var dec: age.Decryptor = try .init(gpa, armor_decoder.interface(), &identities);
    defer dec.deinit();
    var plain: [64]u8 = undefined;
    const n = try dec.read(&plain);
    try testing.expectEqualStrings("armored payload", plain[0..n]);
}
