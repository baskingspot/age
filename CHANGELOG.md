# Changelog

All notable changes to age are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- `age-keygen -pq=false` generates a classic X25519 identity. The default remains `mlkem768x25519`.

## [0.1.0] - 2026-12-21

### Added

- The age v1 library: `format`, `stream`, `armor`, `x25519`, `hybrid`, `scrypt`, and the `Encryptor` and `Decryptor` streaming entry points.
- `age` and `age-keygen` command-line tools.
- The C2SP age test vectors as a test target.
