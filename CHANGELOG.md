# Changelog

All notable changes to this project are documented in this file.

## [0.2.0] - 2026-12-17

### Added

- `keys` subcommand: list every single-byte XOR key (0x01..0xff) whose encoded
  output avoids the bad bytes, with text and `--json` output.
- `verify --key auto`: search keys 0x00..0xff for one that maps the encoded
  bytes back to the original and report it, or a clean mismatch when none
  exists.
- Stdin payload input with `-`, quoted hex strings (`"\\x90\\xc3"`) and
  uppercase `\\X` escapes in hex parsing.

### Tests

- Added tests for clean-key listing, key matching, auto-key verification,
  stdin payloads, quoted hex and randomized key-search and parser fuzz loops.

## [0.1.0] - 2026-12-16

### Added

- Payload parsing (`hex:`, `@file`, plain hex), bad-byte scanning and
  formatting, single-byte XOR with automatic clean-key selection, round-trip
  verification, text encoders (hex, Python, C, Base64), CLI, tests, CI,
  release workflow and MIT license.
