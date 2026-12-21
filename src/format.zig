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

/// A parsed header. The header owns an arena holding its copy of the header
/// bytes, the stanzas, the arguments, and the bodies, so `type`, `args`, and
/// `signed` stay valid until `deinit`. `signed` is the exact bytes through
/// the closing `---`, which the HMAC covers.
pub const Header = struct {
    arena: std.heap.ArenaAllocator,
    stanzas: []Stanza,
    mac: Mac,
    signed: []const u8,

    /// Release the header's arena.
    pub fn deinit(self: *Header) void {
        self.arena.deinit();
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
    gpa: Allocator,
    text: []const u8,
    input: []const u8,
    pos: *usize,
) ParseError!Stanza {
    var arg_buf: [max_args][]const u8 = undefined;
    const split = try splitArgs(text, &arg_buf);
    if (!mem.eql(u8, split.prefix, "->") or split.args.len == 0) return error.InvalidHeader;

    var body: std.ArrayList(u8) = .empty;
    errdefer body.deinit(gpa);
    while (true) {
        const body_line = nextLine(input, pos) orelse return error.InvalidHeader;
        const body_text = body_line[0 .. body_line.len - 1];
        if (body_text.len > columns_per_line) return error.InvalidHeader;
        var decoded: [bytes_per_line]u8 = undefined;
        const bytes = base64.decode(&decoded, body_text) catch return error.InvalidHeader;
        try checkBodyBytes(bytes.len);
        try body.appendSlice(gpa, bytes);
        if (bytes.len < bytes_per_line) break;
    }

    const args = try gpa.alloc([]const u8, split.args.len - 1);
    errdefer gpa.free(args);
    @memcpy(args, split.args[1..]);
    return .{
        .type = split.args[0],
        .args = args,
        .body = try body.toOwnedSlice(gpa),
    };
}

fn checkBodyBytes(len: usize) ParseError!void {
    if (len > bytes_per_line) return error.InvalidHeader;
}

fn findHeaderEnd(input: []const u8) ?usize {
    var pos: usize = 0;
    _ = nextLine(input, &pos) orelse return null;
    while (nextLine(input, &pos)) |line| {
        if (line.len >= "---".len and mem.eql(u8, line[0.."---".len], "---")) return pos;
    }
    return null;
}

/// Parse a header from the front of `input`. The returned header owns
/// everything it references through an arena backed by `gpa`; `consumed` is
/// the offset of the first payload byte.
pub fn parse(gpa: Allocator, input: []const u8) ParseError!Parsed {
    const end = findHeaderEnd(input) orelse return error.InvalidHeader;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    errdefer arena_state.deinit();
    const arena = arena_state.allocator();
    const owned = try arena.dupe(u8, input[0..end]);

    var pos: usize = 0;
    const intro = nextLine(owned, &pos) orelse return error.InvalidHeader;
    if (!mem.eql(u8, intro, version_line ++ "\n")) return error.InvalidHeader;

    var stanzas: std.ArrayList(Stanza) = .empty;
    var tag_bytes: Mac = undefined;
    var signed_end: usize = 0;
    while (true) {
        const start = pos;
        const line = nextLine(owned, &pos) orelse return error.InvalidHeader;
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
        try stanzas.append(arena, try parseStanza(arena, text, owned, &pos));
    }
    if (stanzas.items.len == 0) return error.InvalidHeader;

    return .{
        .header = .{
            .arena = arena_state,
            .stanzas = try stanzas.toOwnedSlice(arena),
            .mac = tag_bytes,
            .signed = owned[0..signed_end],
        },
        .consumed = end,
    };
}

/// Read header bytes from a reader, stopping after the closing line. The
/// returned slice is allocated from `gpa`. The reader's buffer size
/// does not limit the length of a header line.
pub fn readHeader(
    gpa: Allocator,
    reader: *Io.Reader,
) (ParseError || error{ReadFailed})![]u8 {
    var bytes: std.ArrayList(u8) = .empty;
    errdefer bytes.deinit(gpa);
    while (true) {
        const line_start = bytes.items.len;
        while (true) {
            const buffered = reader.buffered();
            if (mem.findScalar(u8, buffered, '\n')) |rel| {
                const take = rel + 1;
                if (bytes.items.len + take > max_header_bytes) return error.InvalidHeader;
                try bytes.appendSlice(gpa, buffered[0..take]);
                reader.toss(take);
                break;
            }
            if (buffered.len > 0) {
                if (bytes.items.len + buffered.len > max_header_bytes)
                    return error.InvalidHeader;
                try bytes.appendSlice(gpa, buffered);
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
    return bytes.toOwnedSlice(gpa);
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

fn writeStanza(list: *std.ArrayList(u8), gpa: Allocator, stanza: Stanza) !void {
    const writer = list;
    try writer.appendSlice(gpa, "-> ");
    try writer.appendSlice(gpa, stanza.type);
    for (stanza.args) |arg| {
        try writer.append(gpa, ' ');
        try writer.appendSlice(gpa, arg);
    }
    try writer.append(gpa, '\n');

    var offset: usize = 0;
    while (stanza.body.len - offset >= bytes_per_line) : (offset += bytes_per_line) {
        var chunk: [columns_per_line]u8 = undefined;
        const encoded = base64.encode(&chunk, stanza.body[offset..][0..bytes_per_line]);
        try writer.appendSlice(gpa, encoded);
        try writer.append(gpa, '\n');
    }
    if (offset < stanza.body.len) {
        var chunk: [columns_per_line]u8 = undefined;
        const encoded = base64.encode(&chunk, stanza.body[offset..]);
        try writer.appendSlice(gpa, encoded);
    }
    try writer.append(gpa, '\n');
}

/// Marshal the header through the opening `---`, without the MAC. These bytes
/// are what the header HMAC covers.
pub fn marshalWithoutMac(
    gpa: Allocator,
    stanzas: []const Stanza,
) (ParseError || error{OutOfMemory})![]u8 {
    if (stanzas.len == 0 or stanzas.len > max_stanzas) return error.InvalidHeader;
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    try list.appendSlice(gpa, version_line ++ "\n");
    for (stanzas) |stanza| {
        try checkStanza(stanza);
        try writeStanza(&list, gpa, stanza);
    }
    try list.appendSlice(gpa, "---");
    return list.toOwnedSlice(gpa);
}

/// Marshal a full header with its MAC. `mac` is the tag to write; the caller
/// computed it; `headerMac` does that for an encryption.
pub fn marshal(
    gpa: Allocator,
    stanzas: []const Stanza,
    tag: [mac_len]u8,
) (ParseError || error{OutOfMemory})![]u8 {
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    const unsigned = try marshalWithoutMac(gpa, stanzas);
    defer gpa.free(unsigned);
    try list.appendSlice(gpa, unsigned);
    var mac_buf: [mac_chars]u8 = undefined;
    const encoded = base64.encode(&mac_buf, &tag);
    try list.append(gpa, ' ');
    try list.appendSlice(gpa, encoded);
    try list.append(gpa, '\n');
    return list.toOwnedSlice(gpa);
}

/// Marshal a header for `file_key`, computing its MAC.
pub fn encode(
    gpa: Allocator,
    file_key: keywrap.FileKey,
    stanzas: []const Stanza,
) (ParseError || error{OutOfMemory})![]u8 {
    const unsigned = try marshalWithoutMac(gpa, stanzas);
    defer gpa.free(unsigned);
    const tag = mac(file_key, unsigned);
    return marshal(gpa, stanzas, tag);
}

test "parse and marshal round-trip" {
    const gpa = testing.allocator;
    const file_key: keywrap.FileKey = "YELLOW SUBMARINE".*;
    const stanzas = [_]Stanza{
        .{ .type = "X25519", .args = &.{"AAAA"}, .body = &.{ 1, 2, 3 } },
    };
    const encoded = try encode(gpa, file_key, &stanzas);
    defer gpa.free(encoded);

    var parsed = try parse(gpa, encoded);
    defer parsed.header.deinit();
    try testing.expectEqual(encoded.len, parsed.consumed);
    try testing.expect(verifyMac(file_key, &parsed.header));

    const again = try marshal(gpa, parsed.header.stanzas, parsed.header.mac);
    defer gpa.free(again);
    try testing.expectEqualStrings(encoded, again);
}
