from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from log_redactor import Redactor, iban_ok, ipv4_ok, luhn_ok, main  # noqa: E402


def b64(obj: dict[str, str]) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


def fake_jwt() -> str:
    # Built at runtime: an unsigned, obviously fake token.
    return f"{b64({'alg': 'none'})}.{b64({'sub': 'demo-user'})}.fakesig"


def red(kinds: tuple[str, ...] | None = None) -> Redactor:
    return Redactor(b"test-key", kinds) if kinds else Redactor(b"test-key")


def test_luhn() -> None:
    assert luhn_ok("4" + "1" * 15)
    assert not luhn_ok("4" + "1" * 14 + "2")
    assert not luhn_ok("123")


def test_iban_mod97() -> None:
    assert iban_ok("GB82 WEST 1234 5698 7654 32")
    assert not iban_ok("GB83 WEST 1234 5698 7654 32")


def test_ipv4_ranges() -> None:
    assert ipv4_ok("203.0.113.42")
    assert not ipv4_ok("999.1.1.1")
    assert not ipv4_ok("01.2.3.4")


def test_email_pseudonym_is_stable_and_hides_value() -> None:
    r = red()
    a = r.redact_line("user=alice@example.com")
    b = r.redact_line("again ALICE@example.com")
    token = a.split("=")[1]
    assert "alice" not in a and token.startswith("<EMAIL:")
    assert token in b
    assert r.report.counts["EMAIL"] == 2 and len(r.report.unique["EMAIL"]) == 1


def test_different_keys_give_different_pseudonyms() -> None:
    line = "ip=203.0.113.9"
    assert Redactor(b"k1").redact_line(line) != Redactor(b"k2").redact_line(line)


def test_card_formats_share_one_pseudonym() -> None:
    card = "4" + "1" * 15
    spaced = " ".join(card[i:i + 4] for i in range(0, 16, 4))
    r = red()
    assert r.redact_line(card) == r.redact_line(spaced.replace(" ", "-")) == r.redact_line(spaced)


def test_non_luhn_numbers_and_versions_survive() -> None:
    line = "order=1234567890123 build 1.2.3 latency_ms=184"
    assert red().redact_line(line) == line


def test_secrets_are_masked_not_pseudonymised() -> None:
    r = red()
    out = r.redact_line(f"password=hunter2 Authorization: Bearer abcdefgh12345678 t={fake_jwt()}")
    assert "hunter2" not in out and "abcdefgh12345678" not in out and "eyJ" not in out
    assert "[SECRET-REDACTED]" in out and "Bearer [BEARER-REDACTED]" in out and "[JWT-REDACTED]" in out


def test_jwt_wins_over_token_keyvalue() -> None:
    out = red().redact_line(f"token={fake_jwt()}")
    assert out.count("REDACTED") == 1


def test_only_filter() -> None:
    out = red(("IPV4",)).redact_line("alice@example.com from 198.51.100.7")
    assert "alice@example.com" in out and "198.51.100.7" not in out


def test_cli_output_file_and_report(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    log = tmp_path / "a.log"
    log.write_text("ok user=bob@example.org ip=198.51.100.7\nnothing here\n")
    out = tmp_path / "clean.log"
    assert main([str(log), "--key", "k", "-o", str(out)]) == 0
    text = out.read_text()
    assert "bob@" not in text and text.endswith("nothing here\n")
    assert "2 lines, 1 changed, 2 values redacted" in capsys.readouterr().err


def test_cli_check_and_json(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    dirty = tmp_path / "d.log"
    dirty.write_text("pwd=abc ip=203.0.113.1\n")
    clean = tmp_path / "c.log"
    clean.write_text("all good\n")
    assert main([str(dirty), "--check", "--json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["by_kind"] == {"SECRET": 1, "IPV4": 1}
    assert main([str(clean), "--check"]) == 0


def test_cli_errors(tmp_path: Path) -> None:
    assert main([str(tmp_path / "missing.log")]) == 2
    f = tmp_path / "x.log"
    f.write_text("x")
    assert main([str(f), "--only", "EMAIL,NOPE"]) == 2
