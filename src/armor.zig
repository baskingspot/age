//! Strict ASCII armor: PEM with the label `AGE ENCRYPTED FILE`.
//!
//! The encoder writes 64-column standard base64 with padding and the exact
//! header and footer lines. The decoder accepts LF or CRLF line endings,
//! ignores whitespace-only lines before the header and after the footer up to
//! 1024 bytes, and rejects anything else: headers inside the block, blank
//! lines, wrong column counts, and non-canonical base64.

const std = @import("std");
const Io = std.Io;
const mem = std.mem;
const testing = std.testing;

const stdx = @import("stdx");
const base64 = stdx.base64.standard;

/// The opening line of an armored file, for callers that detect armor.
pub const begin_line = "-----BEGIN AGE ENCRYPTED FILE-----";
pub const end_line = "-----END AGE ENCRYPTED FILE-----";
const columns = 64;
const bytes_per_line = 48;
const max_whitespace = 1024;
const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn isWhitespace(c: u8) bool {
    return c == ' ' or c == '\t' or c == '\n' or c == '\r' or c == 0x0b or c == 0x0c;
}

fn allWhitespace(bytes: []const u8) bool {
    for (bytes) |c| {
        if (!isWhitespace(c)) return false;
    }
    return true;
}

pub const Error = error{ InvalidArmor, ReadFailed };

/// Decodes an armored age file from a reader. `read` returns 0 once the
/// footer and trailing whitespace are consumed.
pub const Decoder = struct {
    reader: *Io.Reader,
    unread: [bytes_per_line]u8 = undefined,
    unread_pos: usize = 0,
    unread_len: usize = 0,
    started: bool = false,
    finished: bool = false,
    state: Io.Reader = undefined,
    io_buffer: [16 * 1024]u8 = undefined,

    pub fn init(reader: *Io.Reader) Decoder {
        return .{ .reader = reader };
    }

    /// An `Io.Reader` that yields the decoded age file. Read failures,
    /// including invalid armor, surface as `error.ReadFailed`.
    pub fn interface(self: *Decoder) *Io.Reader {
        self.state = .{ .vtable = &reader_vtable, .buffer = &self.io_buffer, .seek = 0, .end = 0 };
        return &self.state;
    }

    fn readLine(self: *Decoder) Error!?[]const u8 {
        const maybe = self.reader.takeDelimiter('\n') catch |err| switch (err) {
            error.ReadFailed => return error.ReadFailed,
            error.StreamTooLong => return error.InvalidArmor,
        };
        const raw = maybe orelse return null;
        return if (raw.len > 0 and raw[raw.len - 1] == '\r') raw[0 .. raw.len - 1] else raw;
    }

    fn start(self: *Decoder) Error!void {
        var removed: usize = 0;
        while (true) {
            const maybe = try self.readLine();
            const line = maybe orelse return error.InvalidArmor;
            if (allWhitespace(line)) {
                removed += line.len + 1;
                if (removed > max_whitespace) return error.InvalidArmor;
                continue;
            }
            if (!mem.eql(u8, line, begin_line)) return error.InvalidArmor;
            self.started = true;
            return;
        }
    }

    fn drainTrailing(self: *Decoder) Error!void {
        var buf: [max_whitespace]u8 = undefined;
        const n = self.reader.readSliceShort(&buf) catch return error.ReadFailed;
        if (n == buf.len) return error.InvalidArmor;
        if (!allWhitespace(buf[0..n])) return error.InvalidArmor;
    }

    pub fn read(self: *Decoder, dest: []u8) Error!usize {
        if (self.unread_pos < self.unread_len) {
            const take = @min(dest.len, self.unread_len - self.unread_pos);
            @memcpy(dest[0..take], self.unread[self.unread_pos..][0..take]);
            self.unread_pos += take;
            return take;
        }
        if (self.finished) return 0;
        if (!self.started) try self.start();

        const maybe = try self.readLine();
        const line = maybe orelse return error.InvalidArmor;
        if (mem.eql(u8, line, end_line)) {
            try self.drainTrailing();
            self.finished = true;
            return 0;
        }
        if (line.len == 0 or line.len > columns) return error.InvalidArmor;
        if (mem.findScalar(u8, line, '\r') != null) return error.InvalidArmor;
        const decoded = base64.decode(&self.unread, line) catch return error.InvalidArmor;
        if (decoded.len == 0) return error.InvalidArmor;
        self.unread_pos = 0;
        self.unread_len = decoded.len;

        if (decoded.len < bytes_per_line) {
            const next = try self.readLine();
            const closing = next orelse return error.InvalidArmor;
            if (!mem.eql(u8, closing, end_line)) return error.InvalidArmor;
            try self.drainTrailing();
            self.finished = true;
        }
        return self.read(dest);
    }
};

fn readStream(r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
    const self: *Decoder = @alignCast(@fieldParentPtr("state", r));
    var buf: [1024]u8 = undefined;
    const want = limit.minInt(buf.len);
    if (want == 0) return 0;
    const n = self.read(buf[0..want]) catch return error.ReadFailed;
    if (n == 0) return error.EndOfStream;
    w.writeAll(buf[0..n]) catch return error.WriteFailed;
    return n;
}

const reader_vtable: Io.Reader.VTable = .{ .stream = readStream };

/// Encodes an age file into armor. `writeAll` streams bytes, and `finish`
/// writes the padding and footer.
pub const Encoder = struct {
    writer: *Io.Writer,
    started: bool = false,
    finished: bool = false,
    carry: [3]u8 = undefined,
    carry_len: u8 = 0,
    line: [columns]u8 = undefined,
    line_len: u8 = 0,

    pub fn init(writer: *Io.Writer) Encoder {
        return .{ .writer = writer };
    }

    fn start(self: *Encoder) Io.Writer.Error!void {
        if (self.started) return;
        try self.writer.writeAll(begin_line ++ "\n");
        self.started = true;
    }

    fn emit(self: *Encoder, c0: u8, c1: u8, c2: u8, c3: u8) Io.Writer.Error!void {
        const chars = [4]u8{ c0, c1, c2, c3 };
        for (chars) |c| {
            self.line[self.line_len] = c;
            self.line_len += 1;
            if (self.line_len == columns) {
                try self.writer.writeAll(&self.line);
                try self.writer.writeByte('\n');
                self.line_len = 0;
            }
        }
    }

    fn group(self: *Encoder, b0: u8, b1: u8, b2: u8) Io.Writer.Error!void {
        try self.emit(
            alphabet[b0 >> 2],
            alphabet[((b0 & 0x03) << 4) | (b1 >> 4)],
            alphabet[((b1 & 0x0f) << 2) | (b2 >> 6)],
            alphabet[b2 & 0x3f],
        );
    }

    pub fn writeAll(self: *Encoder, input: []const u8) Io.Writer.Error!void {
        try self.start();
        for (input) |byte| {
            self.carry[self.carry_len] = byte;
            self.carry_len += 1;
            if (self.carry_len == 3) {
                try self.group(self.carry[0], self.carry[1], self.carry[2]);
                self.carry_len = 0;
            }
        }
    }

    pub fn finish(self: *Encoder) Io.Writer.Error!void {
        if (self.finished) return;
        try self.start();
        if (self.carry_len == 1) {
            const b0 = self.carry[0];
            try self.emit(
                alphabet[b0 >> 2],
                alphabet[(b0 & 0x03) << 4],
                '=',
                '=',
            );
        } else if (self.carry_len == 2) {
            const b0 = self.carry[0];
            const b1 = self.carry[1];
            try self.emit(
                alphabet[b0 >> 2],
                alphabet[((b0 & 0x03) << 4) | (b1 >> 4)],
                alphabet[(b1 & 0x0f) << 2],
                '=',
            );
        }
        if (self.line_len > 0) {
            try self.writer.writeAll(self.line[0..self.line_len]);
            try self.writer.writeByte('\n');
            self.line_len = 0;
        }
        try self.writer.writeAll(end_line ++ "\n");
        self.finished = true;
    }
};

/// An `Io.Writer` that armors everything written to it. Call `finish` after
/// the last byte to write the base64 tail and footer.
pub const Writer = struct {
    encoder: Encoder,
    state: Io.Writer = undefined,
    buffer: [1024]u8 = undefined,

    pub fn init(dst: *Io.Writer) Writer {
        return .{ .encoder = Encoder.init(dst) };
    }

    pub fn interface(self: *Writer) *Io.Writer {
        self.state = .{ .vtable = &writer_vtable, .buffer = &self.buffer };
        return &self.state;
    }

    pub fn finish(self: *Writer) Io.Writer.Error!void {
        try self.state.flush();
        try self.encoder.finish();
    }
};

fn writeDrain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
    const self: *Writer = @alignCast(@fieldParentPtr("state", w));
    const buffered = w.buffered();
    if (buffered.len > 0) {
        self.encoder.writeAll(buffered) catch return error.WriteFailed;
        w.end = 0;
    }
    var total: usize = 0;
    for (data, 0..) |slice, i| {
        const count: usize = if (i + 1 == data.len) splat else 1;
        for (0..count) |_| {
            self.encoder.writeAll(slice) catch return error.WriteFailed;
            total += slice.len;
        }
    }
    return total;
}

const writer_vtable: Io.Writer.VTable = .{ .drain = writeDrain };

test "Decoder interface streams through an Io.Reader" {
    const allocator = testing.allocator;
    var encoded: Io.Writer.Allocating = .init(allocator);
    defer encoded.deinit();
    var enc: Encoder = .init(&encoded.writer);
    try enc.writeAll("hello armor");
    try enc.finish();

    var input: Io.Reader = .fixed(encoded.written());
    var dec: Decoder = .init(&input);
    const iface = dec.interface();
    const plaintext = "hello armor";
    var out_buf: [plaintext.len]u8 = undefined;
    const n = try iface.readSliceShort(&out_buf);
    try testing.expectEqualStrings(plaintext, out_buf[0..n]);
}

test "armor round-trip" {
    const allocator = testing.allocator;
    var encoded: Io.Writer.Allocating = .init(allocator);
    defer encoded.deinit();
    var enc: Encoder = .init(&encoded.writer);
    try enc.writeAll("hello world");
    try enc.finish();

    var reader: Io.Reader = .fixed(encoded.written());
    var dec: Decoder = .init(&reader);
    var out: [64]u8 = undefined;
    var total: usize = 0;
    while (true) {
        const n = try dec.read(out[total..]);
        if (n == 0) break;
        total += n;
    }
    try testing.expectEqualStrings("hello world", out[0..total]);
}
