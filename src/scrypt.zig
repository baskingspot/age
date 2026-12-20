//! The `scrypt` recipient and identity: passphrase encryption.
//!
//! One stanza carries a 16-byte salt and the base-two work factor in
//! decimal. The key is scrypt over the passphrase with
//! `"age-encryption.org/v1/scrypt" || salt`, r = 8, p = 1, and the file key
//! is wrapped with the fixed zero nonce. An scrypt stanza must be the only
//! stanza in its header.

const std = @import("std");
const mem = std.mem;
const Allocator = mem.Allocator;
const testing = std.testing;

const crypto = @import("crypto");
const stdx = @import("stdx");
const base64 = stdx.base64.standard_no_pad;

const format = @import("format.zig");
const keywrap = @import("keywrap.zig");

const label = "age-encryption.org/v1/scrypt";
const salt_len = 16;
const salt_chars = 22;
const default_work_factor: u8 = 18;
const default_max_work_factor: u8 = 22;

/// A passphrase recipient. `password` is borrowed.
pub const Recipient = struct {
    password: []const u8,
    work_factor: u8 = default_work_factor,

    pub const Error = error{ OutOfMemory, CryptoFailed, EmptyPassword };

    /// Wrap `file_key` into one scrypt stanza. The stanza is allocated from
    /// `arena`, while `gpa` backs the scrypt scratch that is freed before the
    /// function returns.
    pub fn wrap(
        self: *const Recipient,
        arena: Allocator,
        gpa: Allocator,
        file_key: keywrap.FileKey,
    ) Error!format.Stanza {
        if (self.password.len == 0) return error.EmptyPassword;
        var salt: [salt_len]u8 = undefined;
        crypto.entropy.fill(&salt);

        var full_salt: [label.len + salt_len]u8 = undefined;
        @memcpy(full_salt[0..label.len], label);
        @memcpy(full_salt[label.len..], &salt);

        var key: keywrap.Key = undefined;
        defer std.crypto.secureZero(u8, &key);
        crypto.scrypt.kdf(
            gpa,
            &key,
            self.password,
            &full_salt,
            .{ .log2_n = self.work_factor, .r = 8, .p = 1 },
            default_max_work_factor,
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.CryptoFailed,
        };

        var wrapped: keywrap.Key = undefined;
        keywrap.sealInto(key, file_key, &wrapped) catch return error.CryptoFailed;

        const args = try arena.alloc([]const u8, 2);
        errdefer arena.free(args);
        const salt_text = try arena.alloc(u8, salt_chars);
        errdefer arena.free(salt_text);
        _ = base64.encode(salt_text, &salt);
        var factor_buf: [3]u8 = undefined;
        const factor_text = mem.print(&factor_buf, "{d}", .{self.work_factor}) catch
            unreachable;
        const factor_arg = try arena.dupe(u8, factor_text);
        errdefer arena.free(factor_arg);
        args[0] = salt_text;
        args[1] = factor_arg;
        const body = try arena.alloc(u8, keywrap.wrapped_len);
        @memcpy(body, &wrapped);
        return .{ .type = "scrypt", .args = args, .body = body };
    }
};

fn parseWorkFactor(text: []const u8) ?u32 {
    if (text.len == 0) return null;
    if (text[0] < '1' or text[0] > '9') return null;
    var value: u32 = 0;
    for (text) |c| {
        if (c < '0' or c > '9') return null;
        const mul = @mulWithOverflow(value, 10);
        if (mul[1] != 0) return null;
        const add = @addWithOverflow(mul[0], c - '0');
        if (add[1] != 0) return null;
        value = add[0];
    }
    return value;
}

/// A passphrase identity. `password` is borrowed.
pub const Identity = struct {
    password: []const u8,
    max_work_factor: u8 = default_max_work_factor,

    pub const Error = error{ InvalidStanza, OutOfMemory, CryptoFailed, EmptyPassword };

    pub fn unwrap(
        self: *const Identity,
        gpa: Allocator,
        stanzas: []const format.Stanza,
    ) Error!?keywrap.FileKey {
        var scrypt_count: usize = 0;
        for (stanzas) |stanza| {
            if (mem.eql(u8, stanza.type, "scrypt")) scrypt_count += 1;
        }
        if (scrypt_count == 0) return null;
        if (scrypt_count != 1 or stanzas.len != 1) return error.InvalidStanza;
        if (self.password.len == 0) return error.EmptyPassword;
        const found = try self.unwrapOne(gpa, stanzas[0]);
        return found;
    }

    fn unwrapOne(
        self: *const Identity,
        gpa: Allocator,
        stanza: format.Stanza,
    ) Error!?keywrap.FileKey {
        if (stanza.args.len != 2) return error.InvalidStanza;
        var salt: [salt_len]u8 = undefined;
        const decoded = base64.decode(&salt, stanza.args[0]) catch return error.InvalidStanza;
        if (decoded.len != salt.len) return error.InvalidStanza;
        const work = parseWorkFactor(stanza.args[1]) orelse return error.InvalidStanza;
        if (work > self.max_work_factor) return error.InvalidStanza;
        if (stanza.body.len != keywrap.wrapped_len) return error.InvalidStanza;

        var full_salt: [label.len + salt_len]u8 = undefined;
        @memcpy(full_salt[0..label.len], label);
        @memcpy(full_salt[label.len..], &salt);

        const log2_n: u8 = @intCast(work);
        var key: keywrap.Key = undefined;
        defer std.crypto.secureZero(u8, &key);
        crypto.scrypt.kdf(
            gpa,
            &key,
            self.password,
            &full_salt,
            .{ .log2_n = log2_n, .r = 8, .p = 1 },
            self.max_work_factor,
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidStanza,
        };
        const file_key = keywrap.open(key, stanza.body) catch return null;
        return file_key;
    }
};

test "work factor parsing is strict" {
    try testing.expectEqual(@as(?u32, 18), parseWorkFactor("18"));
    try testing.expectEqual(@as(?u32, null), parseWorkFactor("018"));
    try testing.expectEqual(@as(?u32, null), parseWorkFactor("0"));
    try testing.expectEqual(@as(?u32, null), parseWorkFactor("-1"));
    try testing.expectEqual(@as(?u32, null), parseWorkFactor("1a"));
    try testing.expectEqual(@as(?u32, null), parseWorkFactor("99999999999999999999"));
}
