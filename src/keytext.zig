//! Bech32 text for fixed-size age keys.

const std = @import("std");
const mem = std.mem;

const stdx = @import("stdx");

pub const DecodeError = error{InvalidKey};

/// Decode `text` with the exact `hrp` into `dest`. The decoded key must fill
/// `dest` exactly; a longer or shorter payload is `error.InvalidKey`.
pub fn decode(hrp: []const u8, dest: []u8, text: []const u8) DecodeError![]const u8 {
    var hrp_buf: [64]u8 = undefined;
    const decoded = stdx.bech32.decode(&hrp_buf, dest, text) catch return error.InvalidKey;
    if (!mem.eql(u8, decoded.hrp, hrp)) return error.InvalidKey;
    if (decoded.data.len != dest.len) return error.InvalidKey;
    return decoded.data;
}

/// Encode `data` under `hrp` into `dest`, which must hold `encodedLen`.
pub fn encode(dest: []u8, hrp: []const u8, data: []const u8) error{NoSpaceLeft}![]u8 {
    return stdx.bech32.encode(dest, hrp, data) catch |err| switch (err) {
        error.NoSpaceLeft => error.NoSpaceLeft,
        else => unreachable,
    };
}

/// The bytes `encode` writes for `hrp` and `data_len` bytes.
pub fn encodedLen(hrp_len: usize, data_len: usize) usize {
    return stdx.bech32.encodedLen(hrp_len, data_len);
}
