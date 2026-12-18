"""Tests for 0.3.0 features."""

from __future__ import annotations

import json

import pytest

from shellforge.cli import main
from shellforge.codec import (
    ShellforgeError,
    best_key,
    decode_cipher,
    encode_cipher,
    find_clean_keys_cipher,
    match_key,
)


def test_v030_add_and_sub_coders() -> None:
    data = b"\x90\x90\xc3"
    for cipher in ("add", "sub"):
        encoded = encode_cipher(data, 5, cipher)
        assert decoded_ok(decode_cipher(encoded, 5, cipher), data)
        assert match_key(data, encoded, cipher) == 5
        assert find_clean_keys_cipher(data, (0, 10, 13), cipher)
        assert best_key(data, (0, 10, 13), cipher) in find_clean_keys_cipher(
            data, (0, 10, 13), cipher
        )
    with pytest.raises(ShellforgeError):
        encode_cipher(data, 256, "add")
    with pytest.raises(ShellforgeError):
        decode_cipher(data, 1, "rot13")
    with pytest.raises(ShellforgeError):
        encode_cipher(data, 1, "rot13")


def decoded_ok(left: bytes, right: bytes) -> bool:
    return left == right


def test_v030_cli_add_sub_keys_and_verify(capsys) -> None:
    assert main(["add", "9090", "--key", "1", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["cipher"] == "add" and payload["roundtrip_ok"] is True
    encoded = payload["encoded"]
    assert main(["sub", "9090", "--key", "auto", "--json"]) == 0
    sub_payload = json.loads(capsys.readouterr().out)
    assert sub_payload["cipher"] == "sub" and sub_payload["roundtrip_ok"] is True
    assert main(["verify", "9090", "--encoded", encoded, "--key", "auto", "--cipher", "add"]) == 0
    assert "roundtrip: OK" in capsys.readouterr().out
    assert (
        main(
            [
                "verify",
                "9090",
                "--encoded",
                sub_payload["encoded"],
                "--key",
                "auto",
                "--cipher",
                "sub",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert main(["keys", "9090", "--cipher", "sub", "--json"]) == 0
    keys_payload = json.loads(capsys.readouterr().out)
    assert keys_payload["key_count"] > 0
    assert main(["add", "9090", "--key", "255", "--json"]) == 0
    capsys.readouterr()
