# age

age file encryption in Zig.

This project is incubating. It is unstable, its API will change, and it is not ready to depend on.

age is Filippo Valsorda's file encryption format, published at [age-encryption.org](https://age-encryption.org/) and specified at [c2sp.org/age](https://c2sp.org/age). The reference implementation is [FiloSottile/age](https://github.com/FiloSottile/age). A file has a textual header that wraps a 16-byte file key per recipient, a ChaCha20-Poly1305 STREAM payload in 64 KiB chunks, Bech32 keys, and an optional strict PEM armor. This package is an independent Zig implementation of the format and its three standard recipients, plus the `age` and `age-keygen` commands. The [C2SP test vectors](https://github.com/C2SP/CCTV) all pass, and `just test` runs them.

```zig
const age = @import("age");

var enc = try age.Encryptor.init(gpa, &writer, &.{.{ .x25519 = recipient }});
try enc.writeAll(plaintext);
try enc.finish();
```

## What is in it

- `format`: parses and writes the header, stanzas, and HMAC over caller buffers.
- `stream`: encrypts and decrypts the STREAM payload across chunk boundaries.
- `armor`: strict PEM armor reading and writing.
- `x25519`, `hybrid`, `scrypt`: the `X25519`, `mlkem768x25519`, and passphrase recipients and identities, with Bech32 key text.
- `Encryptor` and `Decryptor`: stream a whole age file over a `std.Io` reader and writer.
- `age` and `age-keygen`: the command-line tools.

Not implemented:

- SSH recipients (`ssh-ed25519`, `ssh-rsa`) are out of scope. Upstream age deprecates them, and the stanza embeds a tag of the public key.
- Plugin recipients and identities, and the tagged HPKE recipient types (`p256tag`, `mlkem768p256tag`).
- Classic X25519 key generation from `age-keygen`; it generates `mlkem768x25519` identities.
- Seeking within a payload.

## Install

```sh
zig fetch --save git+https://github.com/baskingspot/age
```

Add the module in `build.zig`:

```zig
const age = b.dependency("age", .{ .target = target, .optimize = optimize });
exe.root_module.addImport("age", age.module("age"));
```

`age` builds with Zig 0.17.

## Work on it

Direnv loads the dev shell, and `just ci` runs what CI runs. `just test` also runs the C2SP age test vectors in `testkit/`.

## License

MIT. See `LICENSE`. The C2SP test vectors in `testkit/` come from [C2SP/CCTV](https://github.com/C2SP/CCTV) and are under 0BSD, CC0 1.0, or the Unlicense, as `testkit/README.md` states.
