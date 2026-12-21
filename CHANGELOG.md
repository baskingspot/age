# Changelog

All notable changes to age are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Changed

- Recipient, identity, and codec errors now propagate the underlying crypto and IO errors instead of collapsing them to `CryptoFailed`.
- `format.Header` owns an arena for its copy of the header bytes and stanzas. `format.parse` no longer borrows the input, and `Header.deinit` takes no allocator.

### Added

- The age v1 library: `format`, `stream`, `armor`, `x25519`, `hybrid`, `scrypt`, and the `Encryptor` and `Decryptor` streaming entry points.
- `age` and `age-keygen` command-line tools.
- The C2SP age test vectors as a test target.
