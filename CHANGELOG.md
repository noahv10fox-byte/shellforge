# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-12-16

### Added

- `scan` command that lists bad-byte offsets for hex or raw-file payloads.
- `encode` command with `hex`, `py`, `c` and `base64` output.
- `xor` command with explicit key or automatic smallest clean key search,
  bad-byte reporting and mandatory decode round-trip verification.
- `verify` command to decode an encoded payload and compare it with the
  original.
- JSON output for `scan`, `xor` and `verify`.
- Tests, CI, tag-driven release workflow and MIT license.
