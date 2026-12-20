//! Run the C2SP age test vectors against the public module.

const std = @import("std");
const mem = std.mem;
const Io = std.Io;
const Allocator = mem.Allocator;
const testing = std.testing;
const age = @import("age");
const vectors = @import("testkit_vectors").vectors;

const Sha256 = std.crypto.hash.sha2.Sha256;

const Expect = enum {
    success,
    no_match,
    hmac_failure,
    header_failure,
    payload_failure,
    armor_failure,
};

const Vector = struct {
    name: []const u8,
    expect: Expect,
    payload_hash: ?[32]u8 = null,
    file_key: ?[16]u8 = null,
    identities: []age.Identity,
    armored: bool = false,
    file: []const u8,
};

fn parseHex(comptime N: usize, text: []const u8) ![N]u8 {
    var out: [N]u8 = undefined;
    _ = try std.fmt.hexToBytes(&out, text);
    return out;
}

fn parseExpect(text: []const u8) !Expect {
    if (mem.eql(u8, text, "success")) return .success;
    if (mem.eql(u8, text, "no match")) return .no_match;
    if (mem.eql(u8, text, "HMAC failure")) return .hmac_failure;
    if (mem.eql(u8, text, "header failure")) return .header_failure;
    if (mem.eql(u8, text, "payload failure")) return .payload_failure;
    if (mem.eql(u8, text, "armor failure")) return .armor_failure;
    return error.InvalidExpect;
}

fn decompress(allocator: Allocator, data: []const u8) ![]u8 {
    var input: Io.Reader = .fixed(data);
    var window: [std.compress.flate.max_window_len]u8 = undefined;
    var stream = std.compress.flate.Decompress.init(&input, .zlib, &window);
    return stream.reader.allocRemaining(allocator, .limited(64 * 1024 * 1024));
}

fn parseVector(
    allocator: Allocator,
    name: []const u8,
    data: []const u8,
) !Vector {
    var identities: std.ArrayList(age.Identity) = .empty;
    var vector: Vector = .{
        .name = name,
        .expect = .success,
        .identities = &.{},
        .file = data,
    };
    var compressed = false;
    var rest = data;
    while (true) {
        const end = mem.find(u8, rest, "\n\n") orelse return error.InvalidVector;
        const header = rest[0..end];
        rest = rest[end + 2 ..];
        var lines = mem.splitScalar(u8, header, '\n');
        while (lines.next()) |line| {
            if (mem.findScalar(u8, line, ':')) |colon| {
                const key = line[0..colon];
                const value = mem.trimStart(u8, line[colon + 2 ..], " ");
                if (mem.eql(u8, key, "expect")) {
                    vector.expect = try parseExpect(value);
                } else if (mem.eql(u8, key, "payload")) {
                    vector.payload_hash = try parseHex(32, value);
                } else if (mem.eql(u8, key, "file key")) {
                    if (value.len == 32) vector.file_key = try parseHex(16, value);
                } else if (mem.eql(u8, key, "identity")) {
                    const id = age.Identity.parse(value) catch
                        return error.InvalidIdentity;
                    try identities.append(allocator, id);
                } else if (mem.eql(u8, key, "passphrase")) {
                    try identities.append(allocator, .{
                        .scrypt = .{ .password = value },
                    });
                } else if (mem.eql(u8, key, "armored")) {
                    vector.armored = mem.eql(u8, value, "yes");
                } else if (mem.eql(u8, key, "compressed")) {
                    compressed = mem.eql(u8, value, "zlib");
                } else if (mem.eql(u8, key, "comment")) {
                    // The comment is for a human reading the vector file.
                } else {
                    return error.UnknownVectorKey;
                }
            }
        }
        break;
    }
    vector.identities = try identities.toOwnedSlice(allocator);
    vector.file = if (compressed) try decompress(allocator, rest) else rest;
    return vector;
}

const DecryptResult = union(enum) {
    header_failure,
    no_match,
    hmac_failure,
    plaintext: struct { bytes: []u8, error_failed: bool },
    armor_failure,
};

fn decodeArmor(allocator: Allocator, data: []const u8) !?[]u8 {
    var input: Io.Reader = .fixed(data);
    var decoder = age.armor.Decoder.init(&input);
    var out: std.ArrayList(u8) = .empty;
    var buf: [4096]u8 = undefined;
    while (true) {
        const n = decoder.read(&buf) catch |err| switch (err) {
            error.InvalidArmor => return null,
            error.ReadFailed => return error.ReadFailed,
        };
        if (n == 0) break;
        try out.appendSlice(allocator, buf[0..n]);
    }
    return try out.toOwnedSlice(allocator);
}

fn decrypt(
    allocator: Allocator,
    vector: Vector,
) !DecryptResult {
    var file = vector.file;
    if (vector.armored) {
        file = try decodeArmor(allocator, file) orelse return .armor_failure;
    }
    var input: Io.Reader = .fixed(file);
    var dec: age.Decryptor = undefined;
    dec.initInto(allocator, &input, vector.identities) catch |err| return switch (err) {
        error.InvalidHeader, error.InvalidStanza, error.EmptyPassword => .header_failure,
        error.NoMatch => .no_match,
        error.BadMac => .hmac_failure,
        error.OutOfMemory => error.OutOfMemory,
        error.ReadFailed => error.TestUnexpectedResult,
        error.CryptoFailed => .header_failure,
    };
    defer dec.deinit();

    var out: std.ArrayList(u8) = .empty;
    var buf: [128 * 1024]u8 = undefined;
    var failed = false;
    while (true) {
        const n = dec.read(&buf) catch {
            failed = true;
            break;
        };
        if (n == 0) break;
        try out.appendSlice(allocator, buf[0..n]);
    }
    return .{ .plaintext = .{ .bytes = try out.toOwnedSlice(allocator), .error_failed = failed } };
}

fn hash(bytes: []const u8) [32]u8 {
    var digest: [32]u8 = undefined;
    Sha256.hash(bytes, &digest, .{});
    return digest;
}

fn checkVector(allocator: Allocator, name: []const u8, data: []const u8) !void {
    var arena_state: std.heap.ArenaAllocator = .init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const vector = try parseVector(arena, name, data);
    const result = try decrypt(arena, vector);
    const wanted = vector.expect;

    switch (result) {
        .armor_failure => if (wanted != .armor_failure) return fail(vector, "armor failure"),
        .header_failure => if (wanted != .header_failure) return fail(vector, "header failure"),
        .no_match => if (wanted != .no_match) return fail(vector, "no match"),
        .hmac_failure => if (wanted != .hmac_failure) return fail(vector, "HMAC failure"),
        .plaintext => |plain| {
            if (wanted == .success) {
                if (plain.error_failed) return fail(vector, "unexpected payload failure");
                if (vector.payload_hash) |expected| {
                    if (!mem.eql(u8, &expected, &hash(plain.bytes)))
                        return fail(vector, "payload hash mismatch");
                }
            } else if (wanted == .payload_failure) {
                if (!plain.error_failed) return fail(vector, "expected payload failure");
                if (vector.payload_hash) |expected| {
                    if (!mem.eql(u8, &expected, &hash(plain.bytes)))
                        return fail(vector, "partial payload hash mismatch");
                }
            } else {
                return fail(vector, "expected a failure, got success");
            }
        },
    }
}

fn fail(vector: Vector, message: []const u8) error{TestFailed} {
    std.debug.print("vector {s}: {s}\n", .{ vector.name, message });
    return error.TestFailed;
}

fn normalizeArmor(allocator: Allocator, data: []const u8) ![]u8 {
    const trimmed = mem.trim(u8, data, " \t\r\n\x0b\x0c");
    var out: std.ArrayList(u8) = .empty;
    var i: usize = 0;
    while (i < trimmed.len) : (i += 1) {
        if (trimmed[i] == '\r' and i + 1 < trimmed.len and trimmed[i + 1] == '\n') continue;
        try out.append(allocator, trimmed[i]);
    }
    try out.append(allocator, '\n');
    return out.toOwnedSlice(allocator);
}

fn checkRoundTrip(allocator: Allocator, vector: Vector) !void {
    if (vector.armored) {
        if (vector.expect == .armor_failure) return;
        const payload = try decodeArmor(allocator, vector.file) orelse
            return fail(vector, "armor round-trip decode failed");
        var encoded: Io.Writer.Allocating = .init(allocator);
        defer encoded.deinit();
        var enc = age.armor.Encoder.init(&encoded.writer);
        try enc.writeAll(payload);
        try enc.finish();
        const expected = try normalizeArmor(allocator, vector.file);
        if (!mem.eql(u8, expected, encoded.written()))
            return fail(vector, "armor encoding differs");
        return;
    }
    if (vector.expect == .header_failure or vector.expect == .armor_failure) return;

    const parsed = age.format.parse(allocator, vector.file) catch
        return fail(vector, "valid header did not parse");
    const header = try age.format.marshal(allocator, parsed.header.stanzas, parsed.header.mac);
    defer allocator.free(header);
    if (!mem.eql(u8, header, vector.file[0..parsed.consumed]))
        return fail(vector, "header encoding differs");

    if (vector.expect != .success) return;
    const file_key = vector.file_key orelse return fail(vector, "success vector has no file key");
    const payload = vector.file[parsed.consumed..];
    const nonce: [16]u8 = payload[0..16].*;
    const key = age.stream.deriveKey(file_key, nonce);

    var reader: Io.Reader = .fixed(payload[16..]);
    var dec = try age.stream.Decryptor.init(&reader, key);
    defer dec.deinit();
    var plain: std.ArrayList(u8) = .empty;
    var buf: [128 * 1024]u8 = undefined;
    while (true) {
        const n = try dec.read(&buf);
        if (n == 0) break;
        try plain.appendSlice(allocator, buf[0..n]);
    }

    var ciphertext: Io.Writer.Allocating = .init(allocator);
    defer ciphertext.deinit();
    var enc = try age.stream.Encryptor.init(&ciphertext.writer, key);
    defer enc.deinit();
    try enc.writeAll(plain.items);
    try enc.finish();
    if (!mem.eql(u8, payload[16..], ciphertext.written()))
        return fail(vector, "STREAM ciphertext differs");
}

test "C2SP age test vectors" {
    var passed: usize = 0;
    var failures: usize = 0;
    for (vectors) |entry| {
        checkVector(testing.allocator, entry.name, entry.data) catch |err| {
            std.debug.print("vector {s} failed: {s}\n", .{ entry.name, @errorName(err) });
            failures += 1;
            continue;
        };
        var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        const vector = parseVector(arena, entry.name, entry.data) catch return error.InvalidVector;
        checkRoundTrip(arena, vector) catch |err| {
            std.debug.print("vector {s} round-trip failed: {s}\n", .{ entry.name, @errorName(err) });
            failures += 1;
            continue;
        };
        passed += 1;
    }
    std.debug.print("{d} passed, {d} failed\n", .{ passed, failures });
    try testing.expectEqual(@as(usize, 0), failures);
}
