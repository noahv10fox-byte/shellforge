# shellforge

[![CI](https://github.com/noahv10fox-byte/shellforge/actions/workflows/ci.yml/badge.svg)](https://github.com/noahv10fox-byte/shellforge/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

_Version: 0.3.0_

`shellforge` inspects shellcode byte blobs, finds bad bytes, encodes blobs to
text formats, and applies single-byte XOR encoding with a mandatory
round-trip check. It is an offline analytical tool for labs, detection
engineering and authorized security testing. It does not execute, assemble or
disassemble shellcode.

## Installation

```sh
python -m pip install -e .
shellforge --version
```

Development dependencies:

```sh
python -m pip install -e ".[dev]"
```

## Examples

### XOR encode and verify

```text
$ shellforge xor hex:9090c3 --key 0x55
original_size: 3 bytes
key: 0x55
encoded_size: 3 bytes
bad_bytes: none
roundtrip: OK (3/3 bytes match)
encoded: c5c596
```

The decoded bytes are compared with the original before success is reported.
Use `--key auto` (the default) to choose the smallest key from `0x01` to
`0xff` whose encoded output avoids all bad bytes.

### Scan for bad bytes

```text
$ shellforge scan hex:9000c30a --bad 00,0a
size: 4 bytes
bad_set: 00 0a
hits: 2
offset 0x00000001: 0x00
offset 0x00000003: 0x0a
```

### Encode raw bytes

```text
$ shellforge encode hex:900a --format py
b"\x90\x0a"
```

Formats are `hex`, `py`, `c` and `base64`.

### Verify an encoded payload

```text
$ shellforge verify hex:9090 --encoded hex:c5c5 --key 0x55
original_size: 2 bytes
encoded_size: 2 bytes
key: 0x55
roundtrip: OK
```

A mismatch exits with code 1 and prints `roundtrip: MISMATCH`.

## Input syntax

A payload source can be:

- `hex:9090c3` — explicit hexadecimal.
- plain hexadecimal such as `9090 c3`, `0x90,0x91` or `\x90\xc3`.
  Quoted C/Python hex strings such as `"\x90\xc3"` (single or double quotes)
  and uppercase `\X` escapes are also accepted.
- `@path/to/file.bin` — raw binary file.
- `-` — raw bytes from standard input (used by `scan`, `encode`, `xor`,
  `verify` and `keys` payload arguments).

Bad bytes accept comma- or space-separated values such as `00,0a,0d`, `0x00`
or `\x0a`. The default bad-byte set is `00 0a 0d`.

## Commands

- `scan SOURCE [--bad BYTES] [--json]` — report every bad-byte offset.
- `encode SOURCE [--format hex|py|c|base64]` — encode raw bytes as text.
- `xor SOURCE [--key auto|0xNN] [--bad BYTES] [--format ...] [--allow-bad] [--json]`
  — XOR encode, avoid bad bytes and verify that decoding restores the
  original. An explicit key that leaves bad bytes fails with exit code 1
  unless `--allow-bad` is given.
- `verify ORIGINAL --encoded SOURCE --key 0xNN|auto` — decode an encoded blob
  and compare it with the original. With `--key auto`, every key from `0x00`
  to `0xff` is tried and the first one that maps the encoded bytes to the
  original is reported; if none matches, the result is `MISMATCH` with key
  `none`.
- `keys SOURCE [--bad BYTES] [--json]` — list every key from `0x01` to `0xff`
  for which the encoded payload avoids all bad bytes, or `clean_keys: 0` when
  none exists.

## Showcase

Listing every clean key for a two-byte NOP/NOP payload with the default bad
bytes (`00 0a 0d`):

```console
$ shellforge keys hex:9090 --bad 00,0a,0d
size: 2 bytes
bad_set: 00 0a 0d
clean_keys: 252
keys: 0x01 0x02 ... 0x8f 0x91 ... 0x9c 0x9e 0x9f ... 0xff
```

`0x90`, `0x9a` and `0x9d` are missing because they turn one of the `0x90`
bytes into `00`, `0a` or `0d`.

Recovering the key from an encoded blob:

```console
$ shellforge verify hex:9090 --encoded hex:c5c5 --key auto
original_size: 2 bytes
encoded_size: 2 bytes
key: 0x55
roundtrip: OK
```

JSON form of the same check:

```json
{"original_size": 2, "encoded_size": 2, "key": 85, "key_hex": "0x55", "roundtrip_ok": true}
```

Randomized tests search keys for 100 random payloads and bad-byte sets: when
`best_xor_key` returns a key, the encoded bytes contain no bad bytes and
decode back to the original; when it raises `NoCleanKeyError`, a brute-force
check confirms no key `1..255` works. A 500-case fuzz loop feeds random hex
and bad-byte strings to the parsers; only `ShellforgeError` is allowed.

## ADD and SUB ciphers (0.3.0)

Besides XOR, `shellforge` now supports single-byte additive and subtractive
ciphers with the same bad-byte search, key selection, output formats and
round-trip verification:

```sh
shellforge add 9090c3 --key auto --bad 00,0a,0d --json
shellforge sub 9090c3 --key auto
shellforge keys 9090c3 --cipher add
shellforge verify 9090c3 --encoded 9191c4 --key auto --cipher sub
```

`decode_cipher`, `encode_cipher`, `find_clean_keys_cipher`, `best_key` and
`match_key` in `shellforge.codec` accept `"xor"`, `"add"` or `"sub"`.

## Limits

- Only single-byte XOR is supported. There is no multi-byte key search.
- `--key auto` searches keys `0x01`..`0xff`. If every key produces at least
  one bad byte, the command fails and changes nothing. `keys` does not rank
  keys by anything other than the bad-byte set; it does not consider NUL
  termination, decoder length or instruction alignment.
- `verify --key auto` returns the smallest key (`0x00`..`0xff`) that matches.
  With one-byte payloads or repeating patterns, several keys can match a
  different-length blob only when lengths agree; a single matching key is not
  proof of the key the encoder used for arbitrary data.
- XOR is an encoding, not encryption. It does not make shellcode safe or
  undetectable.
- The tool does not assemble, disassemble, emulate or execute shellcode, and
  it does not generate a decoder stub. Decoding is done in Python for
  verification.
- Input files are read as raw bytes. A file source must use the `@` prefix.
- Use it only with payloads and systems you own or are explicitly authorized
  to test.

- - ADD and SUB are single-byte encodings, weaker than XOR against common
  analysis; they exist for bad-byte avoidance where a decoder stub already uses
  `inc`/`dec` or `add`/`sub`. The tool still does not generate decoder stubs.

## Development

```sh
python -m ruff check .
python -m ruff format --check .
python -m mypy src
python -m pytest --cov --cov-fail-under=85
```

## License

MIT. See [LICENSE](LICENSE).
