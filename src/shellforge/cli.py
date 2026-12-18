"""Command-line interface for shellforge."""

from __future__ import annotations

import argparse
import hmac
import json
import sys
from collections.abc import Sequence

from . import __version__
from .codec import (
    DEFAULT_BAD_BYTES,
    NoCleanKeyError,
    ShellforgeError,
    best_key,
    decode_cipher,
    encode,
    encode_cipher,
    find_bad_bytes,
    find_clean_keys,
    find_clean_keys_cipher,
    format_bad_bytes,
    match_key,
    parse_bad_bytes,
    parse_payload,
)

DEFAULT_BAD_TEXT = format_bad_bytes(DEFAULT_BAD_BYTES)


def _parse_key(value: str) -> int:
    try:
        key = int(value, 0)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid key: {value!r}") from exc
    if not 0 <= key <= 0xFF:
        raise argparse.ArgumentTypeError("key must be between 0x00 and 0xff")
    return key


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="shellforge",
        description="Inspect shellcode bytes, encode them and apply verified XOR encoding.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser("scan", help="find bad-byte offsets in a payload")
    scan.add_argument("source", help="hex payload, hex:HEX or @FILE")
    scan.add_argument(
        "--bad",
        default=DEFAULT_BAD_TEXT,
        help=f"bad bytes, comma or space separated (default: {DEFAULT_BAD_TEXT})",
    )
    scan.add_argument("--json", action="store_true", help="emit JSON")

    enc = subparsers.add_parser("encode", help="encode raw bytes as text")
    enc.add_argument("source", help="hex payload, hex:HEX or @FILE")
    enc.add_argument(
        "--format",
        choices=("hex", "py", "c", "base64"),
        default="hex",
        help="output format (default: hex)",
    )

    xor = subparsers.add_parser(
        "xor", help="XOR-encode a payload, avoid bad bytes and verify the round trip"
    )
    xor.add_argument("source", help="hex payload, hex:HEX, @FILE or - for stdin")
    xor.add_argument(
        "--key",
        default="auto",
        help="single-byte XOR key in decimal/hex, or auto (default: auto)",
    )
    xor.add_argument(
        "--bad",
        default=DEFAULT_BAD_TEXT,
        help=f"bad bytes, comma or space separated (default: {DEFAULT_BAD_TEXT})",
    )
    xor.add_argument(
        "--format",
        choices=("hex", "py", "c", "base64"),
        default="hex",
        help="encoding of the encoded payload (default: hex)",
    )
    xor.add_argument(
        "--allow-bad",
        action="store_true",
        help="keep going even if the encoded payload still contains bad bytes",
    )
    xor.add_argument("--json", action="store_true", help="emit JSON")

    for cipher_name, cipher_help in (
        ("add", "ADD-encode a payload with a single-byte key and verify the round trip"),
        ("sub", "SUB-encode a payload with a single-byte key and verify the round trip"),
    ):
        cipher_cmd = subparsers.add_parser(cipher_name, help=cipher_help)
        cipher_cmd.add_argument("source", help="hex payload, hex:HEX, @FILE or - for stdin")
        cipher_cmd.add_argument(
            "--key",
            default="auto",
            help=f"single-byte {cipher_name.upper()} key in decimal/hex, or auto (default: auto)",
        )
        cipher_cmd.add_argument(
            "--bad",
            default=DEFAULT_BAD_TEXT,
            help=f"bad bytes, comma or space separated (default: {DEFAULT_BAD_TEXT})",
        )
        cipher_cmd.add_argument(
            "--format",
            choices=("hex", "py", "c", "base64"),
            default="hex",
            help="encoding of the encoded payload (default: hex)",
        )
        cipher_cmd.add_argument(
            "--allow-bad",
            action="store_true",
            help="keep going even if the encoded payload still contains bad bytes",
        )
        cipher_cmd.add_argument("--json", action="store_true", help="emit JSON")

    verify = subparsers.add_parser(
        "verify", help="decode an encoded payload and compare it with the original"
    )
    verify.add_argument("original", help="original payload: hex, hex:HEX or @FILE")
    verify.add_argument("--encoded", required=True, help="encoded payload: hex, hex:HEX or @FILE")
    verify.add_argument("--key", required=True, help="single-byte key in decimal/hex, or auto")
    verify.add_argument(
        "--cipher", choices=("xor", "add", "sub"), default="xor", help="cipher (default: xor)"
    )
    verify.add_argument("--json", action="store_true", help="emit JSON")

    keys = subparsers.add_parser("keys", help="list all single-byte keys that avoid the bad bytes")
    keys.add_argument("source", help="hex payload, hex:HEX, @FILE or - for stdin")
    keys.add_argument(
        "--bad",
        default=DEFAULT_BAD_TEXT,
        help=f"bad bytes, comma or space separated (default: {DEFAULT_BAD_TEXT})",
    )
    keys.add_argument(
        "--cipher", choices=("xor", "add", "sub"), default="xor", help="cipher (default: xor)"
    )
    keys.add_argument("--json", action="store_true", help="emit JSON")
    return parser


def _hits_json(hits: list[tuple[int, int]]) -> list[dict[str, int | str]]:
    return [{"offset": offset, "byte": f"{byte:02x}"} for offset, byte in hits]


def _hits_text(hits: list[tuple[int, int]]) -> str:
    if not hits:
        return "none"
    return ", ".join(f"0x{offset:08x}: 0x{byte:02x}" for offset, byte in hits)


def _run_scan(args: argparse.Namespace) -> int:
    data = parse_payload(args.source)
    bad = parse_bad_bytes(args.bad)
    hits = find_bad_bytes(data, bad)
    if args.json:
        print(
            json.dumps(
                {
                    "size": len(data),
                    "bad_set": [f"{byte:02x}" for byte in bad],
                    "hits": _hits_json(hits),
                }
            )
        )
        return 0
    print(f"size: {len(data)} bytes")
    print(f"bad_set: {format_bad_bytes(bad)}")
    print(f"hits: {len(hits)}")
    for offset, byte in hits:
        print(f"offset 0x{offset:08x}: 0x{byte:02x}")
    return 0


def _run_encode(args: argparse.Namespace) -> int:
    print(encode(parse_payload(args.source), args.format))
    return 0


def _resolve_key(value: str, data: bytes, bad: tuple[int, ...], cipher: str = "xor") -> int:
    if value == "auto":
        return best_key(data, bad, cipher)
    try:
        return _parse_key(value)
    except argparse.ArgumentTypeError as exc:
        raise ShellforgeError(str(exc)) from exc


def _run_xor(args: argparse.Namespace, cipher: str = "xor") -> int:
    original = parse_payload(args.source)
    bad = parse_bad_bytes(args.bad)
    key = _resolve_key(args.key, original, bad, cipher)
    encoded = encode_cipher(original, key, cipher)
    hits = find_bad_bytes(encoded, bad)
    decoded = decode_cipher(encoded, key, cipher)
    roundtrip_ok = hmac.compare_digest(decoded, original)
    if not roundtrip_ok:  # pragma: no cover - defensive check
        raise ShellforgeError("round-trip verification failed")
    if hits and not args.allow_bad:
        print(
            "error: encoded payload still contains bad bytes: " + _hits_text(hits),
            file=sys.stderr,
        )
        print(
            "error: choose another --key, change --bad, or pass --allow-bad",
            file=sys.stderr,
        )
        return 1
    encoded_text = encode(encoded, args.format)
    if args.json:
        payload_json: dict[str, object] = {
            "original_size": len(original),
            "key": key,
            "key_hex": f"0x{key:02x}",
            "encoded_size": len(encoded),
            "bad_hits": _hits_json(hits),
            "roundtrip_ok": roundtrip_ok,
            "encoded": encoded_text,
        }
        if cipher != "xor":
            payload_json["cipher"] = cipher
        print(json.dumps(payload_json))
        return 0
    if cipher != "xor":
        print(f"cipher: {cipher}")
    print(f"original_size: {len(original)} bytes")
    print(f"key: 0x{key:02x}")
    print(f"encoded_size: {len(encoded)} bytes")
    print(f"bad_bytes: {_hits_text(hits)}")
    if hits:
        print("warning: encoded payload still contains bad bytes")
    print(f"roundtrip: OK ({len(original)}/{len(original)} bytes match)")
    print(f"encoded: {encoded_text}")
    return 0


def _run_keys(args: argparse.Namespace) -> int:
    data = parse_payload(args.source)
    bad = parse_bad_bytes(args.bad)
    cipher = getattr(args, "cipher", "xor")
    keys = (
        find_clean_keys(data, bad) if cipher == "xor" else find_clean_keys_cipher(data, bad, cipher)
    )
    if args.json:
        print(
            json.dumps(
                {
                    "size": len(data),
                    "bad_set": [f"{byte:02x}" for byte in bad],
                    "key_count": len(keys),
                    "keys": [f"0x{key:02x}" for key in keys],
                }
            )
        )
        return 0
    print(f"size: {len(data)} bytes")
    print(f"bad_set: {format_bad_bytes(bad)}")
    print(f"clean_keys: {len(keys)}")
    if keys:
        print("keys: " + " ".join(f"0x{key:02x}" for key in keys))
    else:
        print("keys: none")
    return 0


def _run_verify(args: argparse.Namespace) -> int:
    original = parse_payload(args.original)
    encoded = parse_payload(args.encoded)
    key: int | None
    cipher = getattr(args, "cipher", "xor")
    if args.key == "auto":
        key = match_key(original, encoded, cipher)
    else:
        try:
            key = _parse_key(args.key)
        except argparse.ArgumentTypeError as exc:
            raise ShellforgeError(str(exc)) from exc
    if key is None:
        ok = False
        key_hex = "none"
    else:
        decoded = decode_cipher(encoded, key, cipher)
        ok = hmac.compare_digest(decoded, original)
        key_hex = f"0x{key:02x}"
    if args.json:
        print(
            json.dumps(
                {
                    "original_size": len(original),
                    "encoded_size": len(encoded),
                    "key": key,
                    "key_hex": key_hex,
                    "roundtrip_ok": ok,
                }
            )
        )
    else:
        print(f"original_size: {len(original)} bytes")
        print(f"encoded_size: {len(encoded)} bytes")
        print(f"key: {key_hex}")
        print("roundtrip: OK" if ok else "roundtrip: MISMATCH")
    return 0 if ok else 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "scan":
            return _run_scan(args)
        if args.command == "encode":
            return _run_encode(args)
        if args.command == "xor":
            return _run_xor(args)
        if args.command == "add":
            return _run_xor(args, "add")
        if args.command == "sub":
            return _run_xor(args, "sub")
        if args.command == "verify":
            return _run_verify(args)
        if args.command == "keys":
            return _run_keys(args)
    except NoCleanKeyError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except ShellforgeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    parser.error("unknown command")  # pragma: no cover - argparse enforces choices
    return 2
