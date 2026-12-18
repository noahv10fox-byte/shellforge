"""Parsing, bad-byte scanning and encoding helpers for shellcode blobs."""

from __future__ import annotations

import base64
import re
import sys
from collections.abc import Iterable
from pathlib import Path

DEFAULT_BAD_BYTES = (0x00, 0x0A, 0x0D)


class ShellforgeError(ValueError):
    """Raised for invalid input or an encoding that cannot be produced."""


class NoCleanKeyError(ShellforgeError):
    """Raised when no single-byte XOR key avoids every bad byte."""


def parse_hex(text: str) -> bytes:
    """Parse common hex spellings such as ``9090``, ``90 c3`` or ``\\x90\\xc3``."""

    cleaned = text.strip()
    if len(cleaned) >= 2 and cleaned[0] == cleaned[-1] and cleaned[0] in {'"', "'"}:
        cleaned = cleaned[1:-1].strip()
    if not cleaned:
        raise ShellforgeError("hex payload must not be empty")
    cleaned = re.sub(r"\\[xX]|0[xX]", " ", cleaned)
    for separator in (",", ":", "_"):
        cleaned = cleaned.replace(separator, " ")
    cleaned = "".join(cleaned.split())
    if not cleaned:
        raise ShellforgeError("hex payload must not be empty")
    if len(cleaned) % 2 != 0:
        raise ShellforgeError("hex payload must contain an even number of digits")
    if not re.fullmatch(r"[0-9a-fA-F]+", cleaned):
        raise ShellforgeError("hex payload contains non-hex characters")
    return bytes.fromhex(cleaned)


def parse_payload(source: str) -> bytes:
    """Load payload bytes from ``hex:...``, ``@FILE``, ``-`` or plain hex."""

    if source == "-":
        buffer = getattr(sys.stdin, "buffer", None)
        data = buffer.read() if buffer is not None else sys.stdin.read().encode()
        if not data:
            raise ShellforgeError("payload on stdin is empty")
        return data
    if source.startswith("hex:"):
        data = parse_hex(source[4:])
        if not data:
            raise ShellforgeError("payload must not be empty")
        return data
    if source.startswith("@"):
        path = Path(source[1:])
        try:
            data = path.read_bytes()
        except OSError as exc:
            raise ShellforgeError(f"cannot read {path}: {exc.strerror or exc}") from exc
        if not data:
            raise ShellforgeError(f"payload file is empty: {path}")
        return data
    data = parse_hex(source)
    if not data:
        raise ShellforgeError("payload must not be empty")
    return data


def parse_bad_bytes(text: str) -> tuple[int, ...]:
    """Parse a comma- or space-separated list of byte values."""

    tokens = [token for token in re.split(r"[\s,]+", text.strip()) if token]
    if not tokens:
        raise ShellforgeError("bad byte list must not be empty")
    values: set[int] = set()
    for token in tokens:
        raw = re.sub(r"^(?:0[xX]|\\x)", "", token)
        if not re.fullmatch(r"[0-9a-fA-F]{1,2}", raw):
            raise ShellforgeError(f"invalid bad byte: {token!r}")
        values.add(int(raw, 16))
    return tuple(sorted(values))


def format_bad_bytes(bad: Iterable[int]) -> str:
    """Format byte values as lowercase two-digit hex separated by spaces."""

    return " ".join(f"{byte:02x}" for byte in bad)


def find_bad_bytes(data: bytes, bad: Iterable[int]) -> list[tuple[int, int]]:
    """Return ``(offset, byte)`` pairs for every payload byte in ``bad``."""

    bad_set = set(bad)
    return [(offset, value) for offset, value in enumerate(data) if value in bad_set]


def xor_bytes(data: bytes, key: int) -> bytes:
    """XOR every byte with ``key``; XOR is its own inverse."""

    if not 0 <= key <= 0xFF:
        raise ShellforgeError(f"XOR key must be between 0x00 and 0xff, got {key}")
    return bytes(value ^ key for value in data)


def decode_xor(data: bytes, key: int) -> bytes:
    """Decode XOR-encoded bytes."""

    return xor_bytes(data, key)


def find_clean_keys(data: bytes, bad: Iterable[int]) -> list[int]:
    """Return every key in 1..255 whose encoded bytes avoid ``bad``."""

    bad_set = set(bad)
    return [key for key in range(1, 256) if all((value ^ key) not in bad_set for value in data)]


def best_xor_key(data: bytes, bad: Iterable[int]) -> int:
    """Return the smallest key in 1..255 whose encoded bytes avoid ``bad``."""

    keys = find_clean_keys(data, bad)
    if not keys:
        raise NoCleanKeyError("no single-byte XOR key avoids all bad bytes for this payload")
    return keys[0]


def match_xor_key(original: bytes, encoded: bytes, *, include_zero: bool = True) -> int | None:
    """Return the first single-byte XOR key that maps ``encoded`` to ``original``."""

    if len(original) != len(encoded):
        return None
    start = 0 if include_zero else 1
    for key in range(start, 256):
        if all((value ^ key) == wanted for value, wanted in zip(encoded, original, strict=True)):
            return key
    return None


def encode(data: bytes, style: str) -> str:
    """Encode bytes as hex, Python literal, C array or Base64."""

    if style == "hex":
        return data.hex()
    if style == "py":
        return 'b"' + "".join(f"\\x{byte:02x}" for byte in data) + '"'
    if style == "c":
        body = ", ".join(f"0x{byte:02x}" for byte in data)
        return f"unsigned char payload[] = {{ {body} }};"
    if style == "base64":
        return base64.b64encode(data).decode("ascii")
    raise ShellforgeError(f"unsupported output style: {style}")


CIPHERS = ("xor", "add", "sub")


def _transform(data: bytes, key: int, cipher: str) -> bytes:
    if not 0 <= key <= 0xFF:
        raise ShellforgeError(f"{cipher.upper()} key must be between 0x00 and 0xff, got {key}")
    if cipher == "xor":
        return bytes(value ^ key for value in data)
    if cipher == "add":
        return bytes((value + key) & 0xFF for value in data)
    if cipher == "sub":
        return bytes((value - key) & 0xFF for value in data)
    raise ShellforgeError(f"unsupported cipher: {cipher}")


def encode_cipher(data: bytes, key: int, cipher: str) -> bytes:
    """Encode bytes with the selected single-byte cipher."""

    return _transform(data, key, cipher)


def decode_cipher(data: bytes, key: int, cipher: str) -> bytes:
    """Decode bytes produced by :func:`encode_cipher`."""

    reverse = {"xor": "xor", "add": "sub", "sub": "add"}.get(cipher)
    if reverse is None:
        raise ShellforgeError(f"unsupported cipher: {cipher}")
    return _transform(data, key, reverse)


def find_clean_keys_cipher(data: bytes, bad: Iterable[int], cipher: str) -> list[int]:
    """Return keys in 1..255 whose encoded output avoids every bad byte."""

    if cipher not in CIPHERS:
        raise ShellforgeError(f"unsupported cipher: {cipher}")
    bad_set = set(bad)
    clean: list[int] = []
    for key in range(1, 256):
        encoded = encode_cipher(data, key, cipher)
        if all(value not in bad_set for value in encoded):
            clean.append(key)
    return clean


def best_key(data: bytes, bad: Iterable[int], cipher: str = "xor") -> int:
    """Return the smallest clean key, or raise :class:`NoCleanKeyError`."""

    keys = find_clean_keys_cipher(data, bad, cipher)
    if not keys:
        raise NoCleanKeyError(
            f"no single-byte {cipher.upper()} key avoids all bad bytes for this payload"
        )
    return keys[0]


def match_key(
    original: bytes, encoded: bytes, cipher: str = "xor", *, include_zero: bool = True
) -> int | None:
    """Return the first key that maps ``encoded`` back to ``original``."""

    if len(original) != len(encoded):
        return None
    start = 0 if include_zero else 1
    for key in range(start, 256):
        if decode_cipher(encoded, key, cipher) == original:
            return key
    return None
