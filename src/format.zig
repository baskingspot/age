//! The textual age header: the version line, recipient stanzas, and the HMAC.
//!
//! `parse` reads a header already in memory and leaves the payload offset in
//! the input. `readHeader` collects the header bytes from a reader, stopping
//! after the closing line. `marshal` writes a header back out, and `mac`
//! computes the HMAC key and tag the closing line carries.

const std = @import("std");
const Hkdf = std.crypto.kdf.hkdf.HkdfSha256;
const timing_safe = std.crypto.timing_safe;
const Io = std.Io;
const mem = std.mem;
const Allocator = mem.Allocator;
const testing = std.testing;

const crypto = @import("crypto");
const hmac = crypto.hmac.HmacSha256;
const stdx = @import("stdx");
const base64 = stdx.base64.standard_no_pad;

const keywrap = @import("keywrap.zig");

/// The one version line this format accepts.
pub const version_line = "age-encryption.org/v1";
/// The read cap on a header, matching the 2 MiB other implementations use.
pub const max_header_bytes = 2 << 20;
/// The most recipient stanzas a header may carry.
pub const max_stanzas = 1024;
/// The most space-separated arguments a stanza line may carry after `->`.
pub const max_args = 128;
/// The MAC length in bytes.
pub const mac_len = 32;
/// A header MAC tag.
pub const Mac = [mac_len]u8;

const columns_per_line = 64;
const bytes_per_line = 48;
const mac_chars = 43;

/// One recipient stanza. Slices borrow the parsed input or the caller's wrap
/// buffers.
pub const Stanza = struct {
    type: []const u8,
    args: []const []const u8,
    body: []const u8,
};

/// A parsed header. `signed` is the exact bytes through the closing `---`,
/// which the HMAC covers. `stanzas` and each body are allocated from the
/// allocator passed to `parse`; `type`, `args`, and `signed` borrow the input.
pub const Header = struct {
    stanzas: []Stanza,
    mac: Mac,
    signed: []const u8,

    pub fn deinit(self: *Header, allocator: Allocator) void {
        for (self.stanzas) |stanza| {
            allocator.free(stanza.body);
            allocator.free(stanza.args);
        }
        allocator.free(self.stanzas);
        self.* = undefined;
    }
};

/// The result of parsing a header out of a buffer.
pub const Parsed = struct {
    header: Header,
    /// The byte offset where the binary payload begins.
    consumed: usize,
};

pub const ParseError = error{
    /// The bytes are not a valid v1 age header.
    InvalidHeader,
    OutOfMemory,
};

const SplitArgs = struct {
    prefix: []const u8,
    args: []const []const u8,
};

fn nextLine(input: []const u8, pos: *usize) ?[]const u8 {
    const start = pos.*;
    const end = mem.findScalarPos(u8, input, start, '\n') orelse return null;
    pos.* = end + 1;
    return input[start .. end + 1];
}

fn isPrintable(arg: []const u8) bool {
    if (arg.len == 0) return false;
    for (arg) |c| {
        if (c < 33 or c > 126) return false;
    }
    return true;
}

/// Split a header line the way the spec's ABNF reads it: one space between
/// printable tokens, no empty tokens, nothing trailing.
fn splitArgs(text: []const u8, buf: *[max_args][]const u8) ParseError!SplitArgs {
    const space = mem.findScalar(u8, text, ' ');
    const prefix = if (space) |i| text[0..i] else text;
    if (space == null) return .{ .prefix = prefix, .args = &.{} };

    var count: usize = 0;
    var rest = text[space.? + 1 ..];
    while (true) {
        const next = mem.findScalar(u8, rest, ' ');
        const arg = if (next) |i| rest[0..i] else rest;
        if (!isPrintable(arg) or count == max_args) return error.InvalidHeader;
        buf[count] = arg;
        count += 1;
        if (next) |i| {
            rest = rest[i + 1 ..];
        } else break;
    }
    return .{ .prefix = prefix, .args = buf[0..count] };
}

fn decodeFixed(dest: []u8, text: []const u8) ParseError![]const u8 {
    if (text.len > base64.encodedLen(dest.len)) return error.InvalidHeader;
    const out = base64.decode(dest, text) catch return error.InvalidHeader;
    if (out.len != dest.len) return error.InvalidHeader;
    return out;
}

fn parseStanza(
    allocator: Allocator,
    text: []const u8,
    input: []const u8,
    pos: *usize,
) ParseError!Stanza {
    var arg_buf: [max_args][]const u8 = undefined;
    const split = try splitArgs(text, &arg_buf);
    if (!mem.eql(u8, split.prefix, "->") or split.args.len == 0) return error.InvalidHeader;

    var body: std.ArrayList(u8) = .empty;
    errdefer body.deinit(allocator);
    while (true) {
        const body_line = nextLine(input, pos) orelse return error.InvalidHeader;
        const body_text = body_line[0 .. body_line.len - 1];
        if (body_text.len > columns_per_line) return error.InvalidHeader;
        var decoded: [bytes_per_line]u8 = undefined;
        const bytes = base64.decode(&decoded, body_text) catch return error.InvalidHeader;
        try checkBodyBytes(bytes.len);
        try body.appendSlice(allocator, bytes);
        if (bytes.len < bytes_per_line) break;
    }

    const args = try allocator.alloc([]const u8, split.args.len - 1);
    errdefer allocator.free(args);
    @memcpy(args, split.args[1..]);
    return .{
        .type = split.args[0],
        .args = args,
        .body = try body.toOwnedSlice(allocator),
    };
}

fn checkBodyBytes(len: usize) ParseError!void {
    if (len > bytes_per_line) return error.InvalidHeader;
}

/// Parse a header from the front of `input`. The returned header borrows
/// `input`; `consumed` is the offset of the first payload byte.
pub fn parse(allocator: Allocator, input: []const u8) ParseError!Parsed {
    var pos: usize = 0;
    const intro = nextLine(input, &pos) orelse return error.InvalidHeader;
    if (!mem.eql(u8, intro, version_line ++ "\n")) return error.InvalidHeader;

    var stanzas: std.ArrayList(Stanza) = .empty;
    errdefer {
        for (stanzas.items) |s| {
            allocator.free(s.body);
            allocator.free(s.args);
        }
        stanzas.deinit(allocator);
    }

    var tag_bytes: [mac_len]u8 = undefined;
    var signed_end: usize = 0;
    while (true) {
        const start = pos;
        const line = nextLine(input, &pos) orelse return error.InvalidHeader;
        const text = line[0 .. line.len - 1];
        if (mem.startsWith(u8, text, "---")) {
            var arg_buf: [max_args][]const u8 = undefined;
            const split = try splitArgs(text, &arg_buf);
            if (!mem.eql(u8, split.prefix, "---") or split.args.len != 1) {
                return error.InvalidHeader;
            }
            if (split.args[0].len != mac_chars) return error.InvalidHeader;
            _ = try decodeFixed(&tag_bytes, split.args[0]);
            signed_end = start + "---".len;
            break;
        }
        if (stanzas.items.len == max_stanzas) return error.InvalidHeader;
        try stanzas.append(allocator, try parseStanza(allocator, text, input, &pos));
    }
    if (stanzas.items.len == 0) return error.InvalidHeader;

    const owned = try stanzas.toOwnedSlice(allocator);
    return .{
        .header = .{
            .stanzas = owned,
            .mac = tag_bytes,
            .signed = input[0..signed_end],
        },
        .consumed = pos,
    };
}

/// Read header bytes from a reader, stopping after the closing line. The
/// returned slice is allocated from `allocator`. The reader's buffer size
/// does not limit the length of a header line.
pub fn readHeader(
    allocator: Allocator,
    reader: *Io.Reader,
) (ParseError || error{ReadFailed})![]u8 {
    var bytes: std.ArrayList(u8) = .empty;
    errdefer bytes.deinit(allocator);
    while (true) {
        const line_start = bytes.items.len;
        while (true) {
            const buffered = reader.buffered();
            if (mem.findScalar(u8, buffered, '\n')) |rel| {
                const take = rel + 1;
                if (bytes.items.len + take > max_header_bytes) return error.InvalidHeader;
                try bytes.appendSlice(allocator, buffered[0..take]);
                reader.toss(take);
                break;
            }
            if (buffered.len > 0) {
                if (bytes.items.len + buffered.len > max_header_bytes)
                    return error.InvalidHeader;
                try bytes.appendSlice(allocator, buffered);
                reader.tossBuffered();
            }
            reader.fillMore() catch |err| switch (err) {
                error.ReadFailed => return error.ReadFailed,
                error.EndOfStream => return error.InvalidHeader,
            };
        }
        const line = bytes.items[line_start..];
        if (line.len >= "---".len and mem.eql(u8, line[0.."---".len], "---")) break;
    }
    return bytes.toOwnedSlice(allocator);
}

/// The HMAC key derived from the file key for the header MAC.
pub fn macKey(file_key: keywrap.FileKey) keywrap.Key {
    const prk = Hkdf.extract("", &file_key);
    var key: keywrap.Key = undefined;
    Hkdf.expand(&key, "header", prk);
    return key;
}

/// Compute the header MAC over the exact signed bytes.
pub fn mac(file_key: keywrap.FileKey, signed: []const u8) Mac {
    var key = macKey(file_key);
    defer std.crypto.secureZero(u8, &key);
    var tag: Mac = undefined;
    hmac.create(&tag, signed, &key);
    return tag;
}

/// Check a header MAC in constant time.
pub fn verifyMac(file_key: keywrap.FileKey, header: *const Header) bool {
    var expected = mac(file_key, header.signed);
    defer std.crypto.secureZero(u8, &expected);
    return timing_safe.eql(Mac, expected, header.mac);
}

fn checkStanza(stanza: Stanza) ParseError!void {
    if (!isPrintable(stanza.type)) return error.InvalidHeader;
    for (stanza.args) |arg| {
        if (!isPrintable(arg)) return error.InvalidHeader;
    }
}

fn writeStanza(list: *std.ArrayList(u8), allocator: Allocator, stanza: Stanza) !void {
    const writer = list;
    try writer.appendSlice(allocator, "-> ");
    try writer.appendSlice(allocator, stanza.type);
    for (stanza.args) |arg| {
        try writer.append(allocator, ' ');
        try writer.appendSlice(allocator, arg);
    }
    try writer.append(allocator, '\n');

    var offset: usize = 0;
    while (stanza.body.len - offset >= bytes_per_line) : (offset += bytes_per_line) {
        var chunk: [columns_per_line]u8 = undefined;
        const encoded = base64.encode(&chunk, stanza.body[offset..][0..bytes_per_line]);
        try writer.appendSlice(allocator, encoded);
        try writer.append(allocator, '\n');
    }
    if (offset < stanza.body.len) {
        var chunk: [columns_per_line]u8 = undefined;
        const encoded = base64.encode(&chunk, stanza.body[offset..]);
        try writer.appendSlice(allocator, encoded);
    }
    try writer.append(allocator, '\n');
}

/// Marshal the header through the opening `---`, without the MAC. These bytes
/// are what the header HMAC covers.
pub fn marshalWithoutMac(
    allocator: Allocator,
    stanzas: []const Stanza,
) (ParseError || error{OutOfMemory})![]u8 {
    if (stanzas.len == 0 or stanzas.len > max_stanzas) return error.InvalidHeader;
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(allocator);
    try list.appendSlice(allocator, version_line ++ "\n");
    for (stanzas) |stanza| {
        try checkStanza(stanza);
        try writeStanza(&list, allocator, stanza);
    }
    try list.appendSlice(allocator, "---");
    return list.toOwnedSlice(allocator);
}

/// Marshal a full header with its MAC. `mac` is the tag to write; the caller
/// computed it; `headerMac` does that for an encryption.
pub fn marshal(
    allocator: Allocator,
    stanzas: []const Stanza,
    tag: [mac_len]u8,
) (ParseError || error{OutOfMemory})![]u8 {
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(allocator);
    const unsigned = try marshalWithoutMac(allocator, stanzas);
    defer allocator.free(unsigned);
    try list.appendSlice(allocator, unsigned);
    var mac_buf: [mac_chars]u8 = undefined;
    const encoded = base64.encode(&mac_buf, &tag);
    try list.append(allocator, ' ');
    try list.appendSlice(allocator, encoded);
    try list.append(allocator, '\n');
    return list.toOwnedSlice(allocator);
}

/// Marshal a header for `file_key`, computing its MAC.
pub fn encode(
    allocator: Allocator,
    file_key: keywrap.FileKey,
    stanzas: []const Stanza,
) (ParseError || error{OutOfMemory})![]u8 {
    const unsigned = try marshalWithoutMac(allocator, stanzas);
    defer allocator.free(unsigned);
    const tag = mac(file_key, unsigned);
    return marshal(allocator, stanzas, tag);
}

test "parse and marshal round-trip" {
    const allocator = testing.allocator;
    const file_key: keywrap.FileKey = "YELLOW SUBMARINE".*;
    const stanzas = [_]Stanza{
        .{ .type = "X25519", .args = &.{"AAAA"}, .body = &.{ 1, 2, 3 } },
    };
    const encoded = try encode(allocator, file_key, &stanzas);
    defer allocator.free(encoded);

    var parsed = try parse(allocator, encoded);
    defer parsed.header.deinit(allocator);
    try testing.expectEqual(encoded.len, parsed.consumed);
    try testing.expect(verifyMac(file_key, &parsed.header));

    const again = try marshal(allocator, parsed.header.stanzas, parsed.header.mac);
    defer allocator.free(again);
    try testing.expectEqualStrings(encoded, again);
}
