from __future__ import annotations

from pathlib import Path

import pytest

from shellforge.codec import (
    NoCleanKeyError,
    ShellforgeError,
    best_xor_key,
    decode_xor,
    encode,
    find_bad_bytes,
    format_bad_bytes,
    parse_bad_bytes,
    parse_hex,
    parse_payload,
    xor_bytes,
)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("9090", b"\x90\x90"),
        ("90 c3", b"\x90\xc3"),
        ("\\x90\\xc3", b"\x90\xc3"),
        ("0x90,0x91", b"\x90\x91"),
        ("00_ff", b"\x00\xff"),
    ],
)
def test_parse_hex_spellings(text: str, expected: bytes) -> None:
    assert parse_hex(text) == expected


def test_parse_hex_errors() -> None:
    for text in ("", "   ", "9", "zz", "90q0"):
        with pytest.raises(ShellforgeError):
            parse_hex(text)


def test_parse_payload_sources(tmp_path: Path) -> None:
    assert parse_payload("hex:90c3") == b"\x90\xc3"
    assert parse_payload("90c3") == b"\x90\xc3"
    file_path = tmp_path / "blob.bin"
    file_path.write_bytes(b"\x00\x01\xff")
    assert parse_payload(f"@{file_path}") == b"\x00\x01\xff"


def test_parse_payload_errors(tmp_path: Path) -> None:
    with pytest.raises(ShellforgeError, match="cannot read"):
        parse_payload("@/definitely/not/here.bin")
    empty = tmp_path / "empty.bin"
    empty.write_bytes(b"")
    with pytest.raises(ShellforgeError, match="empty"):
        parse_payload(f"@{empty}")
    with pytest.raises(ShellforgeError):
        parse_payload("hex:")


def test_bad_bytes_parsing_and_formatting() -> None:
    assert parse_bad_bytes("00,0a, 0D") == (0x00, 0x0A, 0x0D)
    assert parse_bad_bytes("0x0 ff") == (0x00, 0xFF)
    assert parse_bad_bytes("\\x0a,0A") == (0x0A,)
    assert format_bad_bytes((0, 10, 13)) == "00 0a 0d"
    for text in ("", " ", "100", "zz", "-1"):
        with pytest.raises(ShellforgeError):
            parse_bad_bytes(text)


def test_find_bad_bytes() -> None:
    data = b"\x90\x00\xc3\x0a\x90"
    assert find_bad_bytes(data, [0x00, 0x0A]) == [(1, 0x00), (3, 0x0A)]
    assert find_bad_bytes(data, [0xFF]) == []


def test_xor_round_trip_for_all_keys() -> None:
    data = bytes(range(256))
    for key in range(256):
        encoded = xor_bytes(data, key)
        assert decode_xor(encoded, key) == data
    assert xor_bytes(b"\x90\x90", 0x55) == b"\xc5\xc5"
    assert xor_bytes(b"\x90", 0) == b"\x90"
    for key in (-1, 256):
        with pytest.raises(ShellforgeError, match="XOR key"):
            xor_bytes(b"\x00", key)


def test_best_xor_key_prefers_smallest_clean_key() -> None:
    assert best_xor_key(b"\x00", [0x00]) == 1
    assert best_xor_key(b"\x00", [0x01]) == 2
    assert best_xor_key(b"\x00", [0x01, 0x02]) == 3


def test_best_xor_key_impossible() -> None:
    with pytest.raises(NoCleanKeyError, match="no single-byte XOR key"):
        best_xor_key(b"\x00", range(256))


def test_encode_styles() -> None:
    data = b"\x90\x0a"
    assert encode(data, "hex") == "900a"
    assert encode(data, "py") == 'b"\\x90\\x0a"'
    assert encode(data, "c") == "unsigned char payload[] = { 0x90, 0x0a };"
    assert encode(data, "base64") == "kAo="
    with pytest.raises(ShellforgeError, match="unsupported output style"):
        encode(data, "raw")


def test_quoted_and_stdin_payloads(monkeypatch: pytest.MonkeyPatch) -> None:
    import io
    import sys

    assert parse_hex('"\\x90\\xc3"') == b"\x90\xc3"
    assert parse_hex("'\\X90\\XC3'") == b"\x90\xc3"
    with pytest.raises(ShellforgeError, match="empty"):
        parse_hex('""')
    fake = io.BytesIO(b"\x00\xff")
    monkeypatch.setattr(sys, "stdin", type("FakeStdin", (), {"buffer": fake})())
    assert parse_payload("-") == b"\x00\xff"
    empty = io.BytesIO(b"")
    monkeypatch.setattr(sys, "stdin", type("FakeStdin", (), {"buffer": empty})())
    with pytest.raises(ShellforgeError, match="stdin is empty"):
        parse_payload("-")


def test_find_clean_keys_and_match_xor_key() -> None:
    from shellforge.codec import find_clean_keys, match_xor_key

    data = b"\x00\x00"
    bad = [0x00, 0x0A, 0x0D]
    keys = find_clean_keys(data, bad)
    assert keys[:3] == [1, 2, 3]
    assert 0 not in keys
    assert all((0 ^ key) not in bad for key in keys)
    assert best_xor_key(data, bad) == keys[0]
    assert find_clean_keys(b"\x90", []) == list(range(1, 256))
    assert find_clean_keys(b"\x00", range(256)) == []
    encoded = xor_bytes(b"\x90\xc3\x00", 0x5A)
    assert match_xor_key(b"\x90\xc3\x00", encoded) == 0x5A
    assert match_xor_key(b"\x90\xc3", encoded) is None
    assert match_xor_key(b"\x90\xc3\x00", b"\x90\xc3\x00", include_zero=False) != 0
    assert match_xor_key(b"\x90\xc3\x00", b"\x90\xc3\x00", include_zero=False) is None


def test_randomized_bad_byte_key_search() -> None:
    import random

    rng = random.Random(7)
    for _ in range(100):
        data = bytes(rng.randrange(256) for _ in range(rng.randint(1, 24)))
        bad = sorted(set(rng.randrange(256) for _ in range(rng.randint(0, 8))))
        try:
            key = best_xor_key(data, bad)
        except NoCleanKeyError:
            assert all(
                any((value ^ candidate) in bad for value in data) for candidate in range(1, 256)
            )
            continue
        assert key in find_clean_keys_safe(data, bad)
        encoded = xor_bytes(data, key)
        assert find_bad_bytes(encoded, bad) == []
        assert decode_xor(encoded, key) == data


def find_clean_keys_safe(data: bytes, bad: list[int]) -> list[int]:
    from shellforge.codec import find_clean_keys

    return find_clean_keys(data, bad)


def test_fuzz_parse_hex_and_bad_bytes() -> None:
    import random

    rng = random.Random(123)
    alphabet = "0123456789abcdefABCDEFxX\\,:_ \"'gq\n"
    for _ in range(500):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 24)))
        try:
            parsed = parse_hex(text)
        except ShellforgeError:
            continue
        assert isinstance(parsed, bytes)
    for _ in range(300):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 12)))
        try:
            values = parse_bad_bytes(text)
        except ShellforgeError:
            continue
        assert all(0 <= value <= 0xFF for value in values)
