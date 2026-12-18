from __future__ import annotations

import json
from pathlib import Path

import pytest

from shellforge.cli import main


def test_scan_with_hits(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["scan", "hex:9000c30a", "--bad", "00,0a"])
    assert code == 0
    out = capsys.readouterr().out
    assert "size: 4 bytes" in out
    assert "bad_set: 00 0a" in out
    assert "hits: 2" in out
    assert "offset 0x00000001: 0x00" in out
    assert "offset 0x00000003: 0x0a" in out


def test_scan_clean_and_json(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["scan", "hex:9090", "--bad", "00", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload == {"size": 2, "bad_set": ["00"], "hits": []}

    assert main(["scan", "hex:9000", "--bad", "00"]) == 0
    out = capsys.readouterr().out
    assert "hits: 1" in out
    assert "offset 0x00000001: 0x00" in out


def test_encode_command(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["encode", "hex:900a", "--format", "hex"]) == 0
    assert capsys.readouterr().out.strip() == "900a"
    assert main(["encode", "900a", "--format", "py"]) == 0
    assert capsys.readouterr().out.strip() == 'b"\\x90\\x0a"'


def test_encode_all_formats(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    path = tmp_path / "data.bin"
    path.write_bytes(b"\x90\x0a")
    for style, expected in [
        ("hex", "900a"),
        ("py", 'b"\\x90\\x0a"'),
        ("c", "unsigned char payload[] = { 0x90, 0x0a };"),
        ("base64", "kAo="),
    ]:
        assert main(["encode", f"@{path}", "--format", style]) == 0
        assert capsys.readouterr().out.strip() == expected


def test_xor_explicit_key_clean(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["xor", "hex:9090", "--key", "0x55"])
    assert code == 0
    out = capsys.readouterr().out
    assert out.splitlines() == [
        "original_size: 2 bytes",
        "key: 0x55",
        "encoded_size: 2 bytes",
        "bad_bytes: none",
        "roundtrip: OK (2/2 bytes match)",
        "encoded: c5c5",
    ]


def test_xor_auto_key_json(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["xor", "hex:0000", "--bad", "00,0a,0d", "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["key"] == 1
    assert report["key_hex"] == "0x01"
    assert report["encoded"] == "0101"
    assert report["bad_hits"] == []
    assert report["roundtrip_ok"] is True
    assert report["original_size"] == 2
    assert report["encoded_size"] == 2


@pytest.mark.parametrize(
    ("style", "expected"),
    [
        ("hex", "c5c5"),
        ("py", 'b"\\xc5\\xc5"'),
        ("c", "unsigned char payload[] = { 0xc5, 0xc5 };"),
        ("base64", "xcU="),
    ],
)
def test_xor_encoded_formats(capsys: pytest.CaptureFixture[str], style: str, expected: str) -> None:
    assert main(["xor", "hex:9090", "--key", "85", "--format", style]) == 0
    out = capsys.readouterr().out
    assert f"encoded: {expected}" in out


def test_xor_bad_hit_requires_allow_bad(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["xor", "hex:0000", "--key", "0x00"])
    assert code == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "still contains bad bytes" in captured.err
    assert "0x00000000: 0x00" in captured.err

    code = main(["xor", "hex:0000", "--key", "0x00", "--allow-bad"])
    assert code == 0
    captured = capsys.readouterr()
    assert "bad_bytes: 0x00000000: 0x00, 0x00000001: 0x00" in captured.out
    assert "warning: encoded payload still contains bad bytes" in captured.out
    assert "roundtrip: OK" in captured.out


def test_xor_no_clean_key(capsys: pytest.CaptureFixture[str]) -> None:
    all_bytes = ",".join(f"{value:02x}" for value in range(256))
    code = main(["xor", "hex:00", "--bad", all_bytes])
    assert code == 1
    assert "no single-byte XOR key" in capsys.readouterr().err


def test_xor_key_errors(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["xor", "hex:90", "--key", "nope"]) == 2
    assert "invalid key" in capsys.readouterr().err
    assert main(["xor", "hex:90", "--key", "0x100"]) == 2
    assert "between 0x00 and 0xff" in capsys.readouterr().err


def test_verify_ok_mismatch_and_json(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["verify", "hex:9090", "--encoded", "hex:c5c5", "--key", "0x55"]) == 0
    out = capsys.readouterr().out
    assert out.splitlines() == [
        "original_size: 2 bytes",
        "encoded_size: 2 bytes",
        "key: 0x55",
        "roundtrip: OK",
    ]

    assert main(["verify", "hex:9091", "--encoded", "hex:c5c5", "--key", "0x55"]) == 1
    assert "roundtrip: MISMATCH" in capsys.readouterr().out

    assert main(["verify", "hex:9091", "--encoded", "hex:c5c5", "--key", "0x55", "--json"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["roundtrip_ok"] is False
    assert report["key"] == 0x55

    assert main(["verify", "hex:9090", "--encoded", "hex:c5c5", "--key", "zz"]) == 2
    assert "invalid key" in capsys.readouterr().err


def test_cli_input_errors(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    assert main(["scan", "@/missing/file"]) == 2
    assert "error: cannot read" in capsys.readouterr().err
    assert main(["scan", "hex:9000", "--bad", "zz"]) == 2
    assert "invalid bad byte" in capsys.readouterr().err
    empty = tmp_path / "empty.bin"
    empty.write_bytes(b"")
    assert main(["encode", f"@{empty}"]) == 2
    assert "empty" in capsys.readouterr().err


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == "shellforge 0.3.0"


def test_keys_command(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["keys", "hex:9090", "--bad", "00,0a,0d"]) == 0
    out = capsys.readouterr().out
    assert "size: 2 bytes" in out
    assert "bad_set: 00 0a 0d" in out
    assert "clean_keys: 252" in out
    assert "keys: 0x01 0x02" in out

    assert main(["keys", "hex:9090", "--bad", "00,0a,0d", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["key_count"] == 252
    assert data["keys"][0] == "0x01"
    assert data["keys"][-1] == "0xff"
    assert "0x90" not in data["keys"]
    assert "0x9a" not in data["keys"]
    assert "0x9d" not in data["keys"]

    assert main(["keys", "hex:00", "--bad", ",".join(f"{v:02x}" for v in range(256))]) == 0
    assert "clean_keys: 0" in capsys.readouterr().out
    assert (
        main(["keys", "hex:00", "--bad", ",".join(f"{v:02x}" for v in range(256)), "--json"]) == 0
    )
    none = json.loads(capsys.readouterr().out)
    assert none["keys"] == []


def test_verify_auto_key(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["verify", "hex:9090", "--encoded", "hex:c5c5", "--key", "auto"]) == 0
    out = capsys.readouterr().out
    assert "key: 0x55" in out
    assert "roundtrip: OK" in out

    assert main(["verify", "hex:0000", "--encoded", "hex:0000", "--key", "auto"]) == 0
    assert "key: 0x00" in capsys.readouterr().out

    assert main(["verify", "hex:9091", "--encoded", "hex:c5c5", "--key", "auto"]) == 1
    out = capsys.readouterr().out
    assert "key: none" in out
    assert "roundtrip: MISMATCH" in out

    assert main(["verify", "hex:9091", "--encoded", "hex:c5c5", "--key", "auto", "--json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["key"] is None
    assert data["key_hex"] == "none"
    assert data["roundtrip_ok"] is False

    assert main(["verify", "hex:9090", "--encoded", "hex:c5", "--key", "auto"]) == 1
    assert "roundtrip: MISMATCH" in capsys.readouterr().out


def test_xor_from_stdin(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import io
    import sys

    monkeypatch.setattr(sys, "stdin", type("FakeStdin", (), {"buffer": io.BytesIO(b"\x00\x00")})())
    assert main(["xor", "-", "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["key"] == 1
    assert report["encoded"] == "0101"
