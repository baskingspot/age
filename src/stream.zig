//! The STREAM payload: ChaCha20-Poly1305 over 64 KiB chunks.
//!
//! The payload key comes from the file key and the 16-byte nonce that opens
//! the payload. Each chunk nonce is an 11-byte big-endian counter followed by
//! a byte that is 1 on the final chunk and 0 on every other. `Encryptor` and
//! `Decryptor` stream bytes across chunk boundaries; the caller owns the
//! readers and writers.

const std = @import("std");
const Hkdf = std.crypto.kdf.hkdf.HkdfSha256;
const secureZero = std.crypto.secureZero;
const Io = std.Io;
const mem = std.mem;
const testing = std.testing;

const crypto = @import("crypto");
const aead = crypto.aead;

const keywrap = @import("keywrap.zig");

/// Plaintext bytes per chunk.
pub const chunk_size = 64 * 1024;
/// The authentication tag added to each chunk.
pub const tag_len = aead.tag_len;
/// The per-chunk authenticated encryption overhead.
pub const overhead = tag_len;
/// The nonce carried at the start of the payload.
pub const nonce_len = 16;
/// The nonce carried at the start of the payload.
pub const Nonce = [nonce_len]u8;
/// The derived payload key length.
pub const key_len = @sizeOf(keywrap.Key);

fn nonceFor(counter: u88, last: bool) aead.Nonce {
    var nonce: aead.Nonce = @splat(0);
    mem.writeInt(u88, nonce[0..11], counter, .big);
    nonce[aead.nonce_len - 1] = @intFromBool(last);
    return nonce;
}

/// Derive the payload key from the file key and the payload nonce.
pub fn deriveKey(file_key: keywrap.FileKey, nonce: Nonce) keywrap.Key {
    const prk = Hkdf.extract(&nonce, &file_key);
    var key: keywrap.Key = undefined;
    Hkdf.expand(&key, "payload", prk);
    return key;
}

/// Writes a STREAM payload to a writer. `writeAll` buffers until a chunk is
/// full and more input follows; `finish` writes the final chunk, which may be
/// empty, and marks the stream closed.
pub const Encryptor = struct {
    pub const Error = error{ AeadFailed, StreamClosed } || Io.Writer.Error;
    pub const InitError = error{AeadFailed};

    writer: *Io.Writer,
    ctx: aead.Context,
    buf: [chunk_size]u8,
    buf_len: usize,
    counter: u88,
    finished: bool,

    pub fn initInto(self: *Encryptor, writer: *Io.Writer, payload_key: keywrap.Key) InitError!void {
        var key = payload_key;
        defer secureZero(u8, &key);
        const ctx = aead.init(.chacha20_poly1305, &key) catch return error.AeadFailed;
        self.* = .{
            .writer = writer,
            .ctx = ctx,
            .buf = undefined,
            .buf_len = 0,
            .counter = 0,
            .finished = false,
        };
    }

    pub fn init(writer: *Io.Writer, payload_key: keywrap.Key) InitError!Encryptor {
        var self: Encryptor = undefined;
        try self.initInto(writer, payload_key);
        return self;
    }

    pub fn deinit(self: *Encryptor) void {
        aead.deinit(&self.ctx);
        secureZero(u8, &self.buf);
        self.* = undefined;
    }

    pub fn writeAll(self: *Encryptor, input: []const u8) Error!void {
        if (self.finished) return error.StreamClosed;
        var rest = input;
        while (rest.len > 0) {
            const space = chunk_size - self.buf_len;
            const take = @min(space, rest.len);
            @memcpy(self.buf[self.buf_len..][0..take], rest[0..take]);
            self.buf_len += take;
            rest = rest[take..];
            if (self.buf_len == chunk_size and rest.len > 0) try self.flush(false);
        }
    }

    pub fn finish(self: *Encryptor) Error!void {
        if (self.finished) return;
        try self.flush(true);
        self.finished = true;
    }

    fn flush(self: *Encryptor, last: bool) Error!void {
        var out: [chunk_size + overhead]u8 = undefined;
        defer secureZero(u8, &out);
        const nonce = nonceFor(self.counter, last);
        var tag: aead.Tag = undefined;
        aead.encrypt(
            &self.ctx,
            out[0..self.buf_len],
            &tag,
            self.buf[0..self.buf_len],
            "",
            &nonce,
        ) catch return error.AeadFailed;
        @memcpy(out[self.buf_len..][0..tag_len], &tag);
        try self.writer.writeAll(out[0 .. self.buf_len + tag_len]);
        self.buf_len = 0;
        self.counter +%= 1;
    }
};

/// Reads and decrypts a STREAM payload from a reader. A read returns 0 only
/// at a clean end of stream after a final chunk. Plaintext from chunks before
/// a failing chunk is returned before the error.
pub const Decryptor = struct {
    pub const Error = error{
        /// The stream ended without a final chunk.
        Truncated,
        /// A chunk failed authentication, or was too short to hold a tag.
        ChunkFailed,
        /// Bytes followed a final chunk.
        TrailingData,
        /// A non-first chunk carried no plaintext.
        EmptyChunk,
        ReadFailed,
    };
    pub const InitError = error{AeadFailed};

    reader: *Io.Reader,
    ctx: aead.Context,
    cipher: [chunk_size + overhead]u8,
    out: [chunk_size]u8,
    out_pos: usize,
    out_len: usize,
    counter: u88,
    need_trail_check: bool,
    eof: bool,

    pub fn initInto(self: *Decryptor, reader: *Io.Reader, payload_key: keywrap.Key) InitError!void {
        var key = payload_key;
        defer secureZero(u8, &key);
        const ctx = aead.init(.chacha20_poly1305, &key) catch return error.AeadFailed;
        self.* = .{
            .reader = reader,
            .ctx = ctx,
            .cipher = undefined,
            .out = undefined,
            .out_pos = 0,
            .out_len = 0,
            .counter = 0,
            .need_trail_check = false,
            .eof = false,
        };
    }

    pub fn init(reader: *Io.Reader, payload_key: keywrap.Key) InitError!Decryptor {
        var self: Decryptor = undefined;
        try self.initInto(reader, payload_key);
        return self;
    }

    pub fn deinit(self: *Decryptor) void {
        aead.deinit(&self.ctx);
        secureZero(u8, &self.out);
        self.* = undefined;
    }

    pub fn read(self: *Decryptor, dest: []u8) Error!usize {
        while (true) {
            if (self.out_pos < self.out_len) {
                const take = @min(dest.len, self.out_len - self.out_pos);
                @memcpy(dest[0..take], self.out[self.out_pos..][0..take]);
                self.out_pos += take;
                return take;
            }
            if (self.eof) return 0;
            if (self.need_trail_check) {
                try self.checkTrailing();
                continue;
            }
            if (dest.len == 0) return 0;
            try self.nextChunk();
        }
    }

    fn checkTrailing(self: *Decryptor) Error!void {
        var byte: [1]u8 = undefined;
        const n = self.reader.readSliceShort(&byte) catch return error.ReadFailed;
        if (n != 0) return error.TrailingData;
        self.need_trail_check = false;
        self.eof = true;
    }

    fn decryptChunk(self: *Decryptor, ciphertext: []const u8, last: bool) Error!usize {
        if (ciphertext.len < tag_len) return error.ChunkFailed;
        const body = ciphertext[0 .. ciphertext.len - tag_len];
        var tag: aead.Tag = undefined;
        @memcpy(&tag, ciphertext[body.len..]);
        const nonce = nonceFor(self.counter, last);
        aead.decrypt(&self.ctx, self.out[0..body.len], body, &tag, "", &nonce) catch
            return error.ChunkFailed;
        return body.len;
    }

    fn nextChunk(self: *Decryptor) Error!void {
        const enc_size = chunk_size + overhead;
        const n = self.reader.readSliceShort(&self.cipher) catch return error.ReadFailed;
        if (n == 0) return error.Truncated;

        const full = n == enc_size;
        const last = !full;
        if (last and n == overhead and self.counter != 0) return error.EmptyChunk;

        var plain_len: usize = 0;
        if (full) {
            if (self.decryptChunk(self.cipher[0..n], false)) |len| {
                plain_len = len;
            } else |_| {
                plain_len = try self.decryptChunk(self.cipher[0..n], true);
                self.finishChunk(plain_len);
                return;
            }
        } else {
            plain_len = try self.decryptChunk(self.cipher[0..n], true);
            self.finishChunk(plain_len);
            return;
        }
        self.out_pos = 0;
        self.out_len = plain_len;
        self.counter +%= 1;
    }

    fn finishChunk(self: *Decryptor, plain_len: usize) void {
        self.out_pos = 0;
        self.out_len = plain_len;
        self.counter +%= 1;
        self.need_trail_check = true;
    }
};

test "STREAM round-trip across chunk boundaries" {
    const gpa = testing.allocator;
    const key: keywrap.Key = @splat(0x42);

    var ciphertext: Io.Writer.Allocating = .init(gpa);
    defer ciphertext.deinit();
    var enc: Encryptor = try .init(&ciphertext.writer, key);
    defer enc.deinit();
    const plaintext = "the quick brown fox jumps over the lazy dog";
    try enc.writeAll(plaintext[0..10]);
    try enc.writeAll(plaintext[10..]);
    try enc.finish();

    var reader: Io.Reader = .fixed(ciphertext.written());
    var dec: Decryptor = try .init(&reader, key);
    defer dec.deinit();
    var out: [128]u8 = undefined;
    var total: usize = 0;
    while (true) {
        const n = try dec.read(out[total..]);
        if (n == 0) break;
        total += n;
    }
    try testing.expectEqualStrings(plaintext, out[0..total]);
}
