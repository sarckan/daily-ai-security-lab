"""Tests for the Set-Cookie Security Auditor."""

import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import cookie_auditor as ca  # noqa: E402


def rules(header: str, host: str | None = None) -> set[str]:
    cookies = ca.parse_headers(f"Set-Cookie: {header}")
    return {f.rule for f in ca.audit(cookies, host)}


def strong_value() -> str:
    return secrets.token_hex(16)  # 128 bits, built at runtime


def test_parse_attributes_case_insensitive():
    c = ca.parse_set_cookie(" sid=abc; SECURE; HttpOnly; samesite=Lax; Path=/", 3)
    assert c is not None and c.name == "sid" and c.value == "abc" and c.line == 3
    assert c.secure and c.attrs["samesite"] == "Lax" and c.attrs["path"] == "/"


def test_parse_headers_ignores_other_lines_and_garbage():
    text = "HTTP/1.1 200 OK\nContent-Type: text/html\nset-cookie: a=1\nSet-Cookie: novalue\n"
    cookies = ca.parse_headers(text)
    assert [c.name for c in cookies] == ["a"] and cookies[0].line == 3


def test_well_configured_session_cookie_is_clean():
    assert rules(f"__Host-sid={strong_value()}; Secure; HttpOnly; Path=/; SameSite=Lax") == set()


def test_missing_flags_on_session_cookie():
    found = rules(f"sessionid={strong_value()}; Path=/")
    assert {"C01", "C02", "C03"} <= found


def test_non_session_cookie_severity_is_lower():
    cookies = ca.parse_headers("Set-Cookie: theme=dark; Path=/")
    sev = {f.rule: f.severity for f in ca.audit(cookies)}
    assert sev == {"C01": "MEDIUM", "C03": "LOW"}


def test_csrf_cookie_does_not_need_httponly():
    assert "C02" not in rules(f"csrftoken={strong_value()}; Secure; SameSite=Strict")


def test_samesite_none_without_secure():
    assert "C04" in rules("tracking=1; SameSite=None")


def test_secure_prefix_requires_secure():
    assert "C05" in rules("__Secure-id=1; SameSite=Lax")


def test_host_prefix_rules():
    found = ca.audit(ca.parse_headers("Set-Cookie: __Host-x=1; Secure; Path=/app; Domain=example.com"))
    msg = next(f.message for f in found if f.rule == "C06")
    assert "Path must be /" in msg and "Domain not allowed" in msg


def test_domain_widening_and_long_lifetime():
    found = rules(f"auth={strong_value()}; Secure; HttpOnly; SameSite=Lax; Domain=.example.com; Max-Age=7776000")
    assert {"C07", "C08"} <= found


def test_expires_in_the_far_future_counts_as_long_lived():
    found = rules(f"remember_me={strong_value()}; Secure; HttpOnly; SameSite=Lax; "
                  "Expires=Wed, 01 Jan 2200 00:00:00 GMT")
    assert "C08" in found


def test_entropy_estimate():
    assert ca.entropy_bits("48213") < 20
    assert ca.entropy_bits(secrets.token_hex(16)) == 128
    assert "C09" in rules("sessionid=48213; Secure; HttpOnly; SameSite=Lax")


def test_client_side_authorisation_and_email():
    assert "C10" in rules("prefs=role=admin|lang=en; Secure; SameSite=Lax")
    assert "C10" in rules("is_admin=true; Secure; SameSite=Lax")
    assert "C10" in rules("user=alice%40example.org; Secure; SameSite=Lax")


def test_duplicate_with_different_attributes():
    text = "Set-Cookie: a=1; Secure; SameSite=Lax\nSet-Cookie: a=2; SameSite=Lax\n"
    assert "C11" in {f.rule for f in ca.audit(ca.parse_headers(text))}


def test_foreign_domain():
    assert "C12" in rules("x=1; Secure; SameSite=Lax; Domain=other.net", host="app.example.com")
    assert "C12" not in rules("x=1; Secure; SameSite=Lax; Domain=.example.com", host="app.example.com")


def test_score_and_grade():
    assert ca.risk_score([]) == 0 and ca.grade(0) == "A"
    f = ca.Finding("C01", "HIGH", "x", 1, "")
    assert ca.risk_score([f] * 5) == 100 and ca.grade(100) == "F"
    assert ca.grade(10) == "B" and ca.grade(30) == "C" and ca.grade(50) == "D"


def test_cli_examples_and_exit_codes(capsys):
    ex = ROOT / "examples"
    assert ca.main([str(ex / "response_headers.txt"), "--host", "app.example.com"]) == 1
    out = capsys.readouterr().out
    assert "Risk score: 100/100   grade: F" in out
    assert ca.main([str(ex / "fixed_headers.txt"), "--host", "app.example.com"]) == 0
    assert "grade: A" in capsys.readouterr().out


def test_cli_json_fail_on_and_bad_input(tmp_path, capsys):
    p = tmp_path / "h.txt"
    p.write_text("Set-Cookie: theme=dark; Path=/\n")
    assert ca.main([str(p), "--json"]) == 0
    assert '"grade": "B"' in capsys.readouterr().out
    assert ca.main([str(p), "--fail-on", "MEDIUM"]) == 1
    empty = tmp_path / "e.txt"
    empty.write_text("Content-Type: text/html\n")
    assert ca.main([str(empty)]) == 2
    assert ca.main([str(tmp_path / "missing.txt")]) == 2
