<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/static/logo-dark.svg">
    <img src="docs/static/logo.svg" alt="age" height="48">
  </picture>
</h1>

age file encryption in Zig.

age is Filippo Valsorda's file encryption format, published at [age-encryption.org](https://age-encryption.org/) and specified at [c2sp.org/age](https://c2sp.org/age). The reference implementation is [FiloSottile/age](https://github.com/FiloSottile/age). A file has a textual header that wraps a 16-byte file key per recipient, a ChaCha20-Poly1305 STREAM payload in 64 KiB chunks, Bech32 keys, and an optional strict PEM armor. This package is an independent Zig implementation of the format and its three standard recipients, plus the `age` and `age-keygen` commands. The [C2SP test vectors](https://github.com/C2SP/CCTV) all pass, and `just test` runs them.

```zig
const age = @import("age");

var enc: age.Encryptor = try .init(gpa, &writer, recipients);
try enc.writeAll(plaintext);
try enc.finish();
```

## What is in it

- [Header and stanzas](https://baskingspot.dev/age/#header-and-stanzas): `format` parses and writes the v1 header, enforces the stanza grammar, and checks the header HMAC.
- [Stream payload](https://baskingspot.dev/age/#stream-payload): `stream` encrypts and decrypts the 64 KiB ChaCha20-Poly1305 chunks, and `Encryptor` and `Decryptor` stream a whole file over a reader and a writer.
- [Recipients](https://baskingspot.dev/age/#recipients): `x25519`, `hybrid`, and `scrypt` wrap the file key, with Bech32 text for identities and recipients.
- [Armor](https://baskingspot.dev/age/#armor): `armor` reads and writes the strict PEM form, and the CLI detects it on decrypt.
- [Command line](https://baskingspot.dev/age/#command-line): `age` encrypts and decrypts files, and `age-keygen` creates identities and converts them to recipients.

Not implemented:

- SSH recipients (`ssh-ed25519`, `ssh-rsa`) are out of scope. Upstream age deprecates them, and the stanza embeds a tag of the public key.
- Plugin recipients and plugin identity files.
- The tagged HPKE recipient types `p256tag` and `mlkem768p256tag`.
- Classic X25519 key generation from `age-keygen`; it generates `mlkem768x25519` identities.
- Payload seeking.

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

## Documentation

- The [guide](https://baskingspot.dev/age/) says which piece to use for a task, with examples that compile.
- The [API reference](https://baskingspot.dev/age/api/) documents every symbol.
- [`docs/examples/root.zig`](https://github.com/baskingspot/age/blob/main/docs/examples/root.zig) is the code the guide shows, compiled against the public module.

## Work on it

```sh
just ci
```

Direnv loads the dev shell. `just` lists the recipes, `just ci` runs the tests, the lint, and the docs build, and `just doc` builds the guide and API reference. `just test` also runs the C2SP age test vectors in `testkit/`.

## License

MIT. See [LICENSE](LICENSE). The logo files in `docs/static/` are baskingspot marks and are not covered by the MIT license. See [`docs/static/LICENSE`](docs/static/LICENSE). The C2SP test vectors in `testkit/` come from [C2SP/CCTV](https://github.com/C2SP/CCTV) and are under 0BSD, CC0 1.0, or the Unlicense, as `testkit/README.md` states.

## How it's made

Built with LLM assistance. [How, in detail](https://github.com/baskingspot/.github/blob/main/docs/AI.md).

<a href="https://github.com/baskingspot"><img src="https://raw.githubusercontent.com/baskingspot/.github/main/brand/assets/badge.svg" alt="baskingspot" height="24"></a>
