+++
title = "age"
+++

age file encryption in Zig.

age is Filippo Valsorda's file encryption format, published at [age-encryption.org](https://age-encryption.org/) and specified at [c2sp.org/age](https://c2sp.org/age). The reference implementation is [FiloSottile/age](https://github.com/FiloSottile/age). A file has a textual header that wraps a 16-byte file key per recipient, a ChaCha20-Poly1305 STREAM payload in 64 KiB chunks, Bech32 keys, and an optional strict PEM armor. This package is an independent Zig implementation of the format and its three standard recipients, plus the `age` and `age-keygen` commands. The [C2SP test vectors](https://github.com/C2SP/CCTV) all pass.

- [Header and stanzas](#header-and-stanzas): `format` parses and writes the v1 header, enforces the stanza grammar, and checks the header HMAC.
- [Stream payload](#stream-payload): `stream` encrypts and decrypts the 64 KiB ChaCha20-Poly1305 chunks, and `Encryptor` and `Decryptor` stream a whole file over a reader and a writer.
- [Recipients](#recipients): `x25519`, `hybrid`, and `scrypt` wrap the file key, with Bech32 text for identities and recipients.
- [Armor](#armor): `armor` reads and writes the strict PEM form, and the CLI detects it on decrypt.
- [Command line](#command-line): `age` encrypts and decrypts files, and `age-keygen` creates identities and converts them to recipients.
- [Limits](#limits): recipient types and operations this package leaves out.

The [API reference](api/) documents every public symbol.

# Getting started

## Install

```sh
zig fetch --save https://baskingspot.dev/age/v0.1.0.tar.gz
```

Add the module in `build.zig`:

```zig
const age = b.dependency("age", .{ .target = target, .optimize = optimize });
exe.root_module.addImport("age", age.module("age"));
```

`age` builds with Zig 0.17.

## Import it

```zig
const age = @import("age");
```

## Read the examples

[`docs/examples/root.zig`](https://github.com/baskingspot/age/blob/main/docs/examples/root.zig) is the code this guide shows, compiled against the public module and run by `just test`.

# Header and stanzas

`format.parse(gpa, input)` reads a v1 header from the front of a buffer and returns a `format.Header` and the offset where the payload starts. The header owns an arena backed by `gpa`, so the stanzas, arguments, bodies, and `signed` bytes stay valid after the caller's input goes away. Call `Header.deinit()` to release that arena.

The parser enforces the ABNF from the specification: the `age-encryption.org/v1` version line, one or more stanzas, base64 bodies wrapped at 64 columns with a final line shorter than 64, and the closing `---` line with a 43-character canonical base64 MAC. A header is capped at 2 MiB and 1024 stanzas. Canonical base64 comes from `stdx.base64`, so padding, whitespace, and nonzero trailing bits are rejected. Any grammar violation returns `error.InvalidHeader`.

`format.readHeader(gpa, reader)` collects the header bytes from a `std.Io.Reader` and stops after the closing line. It does not depend on the reader's buffer size, so long argument lines from the hybrid recipient read the same way with any buffer. The returned slice is allocated from `gpa`.

`format.marshalWithoutMac(gpa, stanzas)` writes the header through the opening `---`, the bytes the HMAC covers. `format.mac(file_key, signed)` computes the HMAC-SHA-256 tag under `HKDF-SHA-256(ikm = file key, salt = empty, info = "header")`. `format.encode(gpa, file_key, stanzas)` produces the complete header with its MAC, and `format.verifyMac(file_key, header)` checks a parsed header in constant time.

# Stream payload

The payload starts with a 16-byte nonce followed by 64 KiB chunks, each encrypted with ChaCha20-Poly1305 under `HKDF-SHA-256(ikm = file key, salt = nonce, info = "payload")`. The 12-byte chunk nonce is an 11-byte big-endian counter starting at zero and a final byte that is 1 on the last chunk and 0 on every other. `stream.deriveKey(file_key, nonce)` derives the payload key. `stream.chunk_size` is 65536 and `stream.nonce_len` is 16.

`stream.Encryptor` buffers input until a full chunk is ready and flushes when more input follows, or at `finish()`, which writes the final chunk and allows an empty final chunk for an empty payload. `stream.Decryptor` returns plaintext one chunk at a time; it returns 0 only after a final chunk and a clean end of stream. A chunk that fails authentication returns `error.ChunkFailed`, a short stream without a final chunk returns `error.Truncated`, an empty non-first final chunk returns `error.EmptyChunk`, and bytes after a final chunk return `error.TrailingData`. Plaintext from earlier chunks is returned before the error.

`age.Encryptor` and `age.Decryptor` combine the header, recipient wrapping, the nonce, and the payload stream. `Encryptor.init` writes the header and nonce immediately, then `writeAll` and `finish` stream plaintext. `Decryptor.init` reads the header, unwraps a file key, checks the MAC, reads the nonce, and then `read` returns plaintext. Both take a `gpa` that backs temporary header construction and scrypt scratch only; nothing allocated from it survives `init`.

```zig
var enc: age.Encryptor = try .init(gpa, &writer, recipients);
defer enc.deinit();
try enc.writeAll(plaintext);
try enc.finish();
```

# Recipients

The module provides the three recipients the age specification defines:

- `x25519`: the classic X25519 recipient. The identity is a 32-byte secret written as uppercase Bech32 with HRP `AGE-SECRET-KEY-`, and the recipient is its public key written as lowercase `age1...`.
- `hybrid`: the `mlkem768x25519` post-quantum recipient. The identity is a 32-byte seed with HRP `AGE-SECRET-KEY-PQ-`, and the recipient is the 1216-byte public key written as `age1pq1...`.
- `scrypt`: the passphrase recipient. It wraps the file key with scrypt over `"age-encryption.org/v1/scrypt" || salt`, r = 8, p = 1, and refuses to coexist with any other stanza type. `Recipient` defaults to work factor 18 and `Identity` caps decryption at 22.

`age.Recipient` and `age.Identity` are tagged unions over the three types. `Recipient.parse` accepts `age1...` and `age1pq...` text, and `Identity.parse` accepts `AGE-SECRET-KEY-1...` and `AGE-SECRET-KEY-PQ-1...` text. `Recipient.parse` and `Identity.parse` both use `stdx.bech32`, which has no 90-character limit, computes the checksum over the lowercase form, and rejects mixed case. The hybrid recipient strings are about 1950 characters.

`x25519.Identity.fromSecret`, `hybrid.Identity.fromSecret`, and the `generate` functions take raw key bytes. `encode` writes the Bech32 text into a caller buffer, and `recipient()` returns the public recipient. `clear()` zeroes the secret bytes.

An X25519 or hybrid encryption cannot mix a `hybrid` recipient with a classic or passphrase recipient: the post-quantum guarantee only holds when every recipient is post-quantum. `age.Encryptor` returns `error.IncompatibleRecipients` for that mix, for two passphrase recipients, or for mixing passphrase with any other recipient.

```zig
const secret: age.x25519.SecretKey = @splat(0x42);
const identity: age.x25519.Identity = try .fromSecret(secret);
const recipients = [_]age.Recipient{.{ .x25519 = identity.recipient() }};
const identities = [_]age.Identity{.{ .x25519 = identity }};
```

```zig
var dec = try age.Decryptor.init(gpa, &reader, &identities);
defer dec.deinit();
const n = try dec.read(&plain);
```

Each recipient owns its stanza format. `x25519.Recipient.wrap` and `hybrid.Recipient.wrap` take an arena and return a `format.Stanza` allocated from it. `scrypt.Recipient.wrap` takes an arena for the stanza and a `gpa` for the scrypt scratch, which is freed before the call returns. `Identity.unwrap` returns `null` when a stanza is not addressed to that identity, so a caller can try several identities in order.

# Armor

`age.armor` implements the strict PEM form with the label `AGE ENCRYPTED FILE`, 64-column padded standard base64, and no headers. `armor.Encoder` and `armor.Decoder` stream bytes and expose `Interface` adapters that implement `std.Io.Writer` and `std.Io.Reader`. `armor.Writer` wraps an existing `std.Io.Writer` so `Encryptor` can write directly into the armor stream.

The decoder accepts LF and CRLF line endings, ignores up to 1024 bytes of whitespace before the header and after the footer, and rejects any other line before or after the block, blank lines inside the block, wrong column counts, missing padding, and non-canonical base64. Every failure is `error.InvalidArmor`.

```zig
var arm: age.armor.Writer = .init(&writer);
var enc: age.Encryptor = try .init(gpa, arm.interface(), &recipients);
try enc.writeAll(plaintext);
try enc.finish();
try arm.finish();
```

The `age` command detects armor on decrypt by looking for the opening line after leading whitespace, so `-a` is only needed for encryption.

# Command line

`age` encrypts and decrypts one input file or standard input, with standard output or `-o` as the destination. The flags follow the upstream command:

- `-r, --recipient RECIPIENT` encrypts to a recipient; repeatable.
- `-R, --recipients-file PATH` reads recipients from a file, one per line; blank lines and `#` comments are ignored.
- `-p, --passphrase` encrypts with a passphrase read from the terminal with echo off, confirmed twice.
- `-i, --identity PATH` reads identities for decryption; repeatable. Without `-i`, `age -d` prompts for a passphrase.
- `-a, --armor` writes armored output.
- `-e` and `-d` select encryption or decryption; encryption is the default.
- `-o, --output PATH` writes to a file.

`age-keygen` generates an `mlkem768x25519` identity by default and prints its recipient as a comment above the secret key. With `-pq=false` it generates a classic X25519 identity instead. With `-o PATH` it creates the file with mode 0600 and also prints the public key to standard error. `age-keygen -y [INPUT]` converts an identity file to recipients, one per line.

```sh
age-keygen -o key.txt
age-keygen -pq=false -o classic.txt
age-keygen -y key.txt > recipients.txt
age -R recipients.txt -o secret.age secret.txt
age -d -i key.txt secret.age
```

`age` returns 0 on success, 1 on an I/O or cryptographic failure, and 2 on a usage error.

# Limits

- SSH recipients (`ssh-ed25519`, `ssh-rsa`) are out of scope. Upstream age deprecates them, and the stanza embeds a tag of the public key. The Ed25519 conversion and RSA-OAEP primitives remain available in `baskingspot/crypto` for other uses.
- Plugin recipients and plugin identity files are not implemented. The CLI rejects plugin text as an invalid recipient.
- The tagged HPKE recipient types `p256tag` and `mlkem768p256tag` are not implemented. `crypto.hpke` provides base mode, but age has no identity type for hardware-backed keys.
- Payload seeking is not implemented. `Decryptor.read` reads forward through the chunks, and an end-relative seek would need to decrypt and authenticate the final chunk first.
- A header is capped at 2 MiB and 1024 stanzas, and a stanza at 128 arguments. These match the caps in the reference implementation.
