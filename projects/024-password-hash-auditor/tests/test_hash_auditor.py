"""Tests for the Password Hash Auditor. Hash fixtures are built at runtime."""
from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import hash_auditor as ha  # noqa: E402

ALPHA = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"


def filler(n: int) -> str:
    return (ALPHA * (n // len(ALPHA) + 1))[:n]


def bcrypt(cost: int) -> str:
    return f"$2b${cost:02d}${filler(53)}"


def argon2id(m: int, t: int) -> str:
    return f"$argon2id$v=19$m={m},t={t},p=1$c2FsdHNhbHQ${filler(43)}"


def rules(acc: ha.Account) -> set[str]:
    return {f.rule for f in acc.findings}


def audit_one(h: str) -> ha.Account:
    report = ha.audit_lines([f"u:{h}"])
    assert len(report.accounts) == 1
    return report.accounts[0]


@pytest.mark.parametrize("h, scheme", [
    (argon2id(19456, 2), "argon2id"),
    (bcrypt(12), "bcrypt"),
    ("$scrypt$ln=17,r=8,p=1$c2FsdA$aGFzaA", "scrypt"),
    ("$pbkdf2-sha512$210000$c2FsdA$aGFzaA", "pbkdf2-sha512"),
    ("pbkdf2_sha256$600000$salt$aGFzaA==", "pbkdf2-sha256"),
    (f"$6$abcdefgh${filler(86)}", "sha512crypt"),
    (f"$1$abcdefgh${filler(22)}", "md5crypt"),
    (f"$apr1$abcdefgh${filler(22)}", "apr1-md5"),
    ("$y$j9T$salt$hash", "yescrypt"),
    (hashlib.sha1(b"x").hexdigest(), "raw SHA-1"),
    (hashlib.sha256(b"x").hexdigest(), "raw SHA-256"),
    ("ab" + filler(11), "des-crypt"),
    ("hunter2", "unrecognised"),
])
def test_identify(h: str, scheme: str) -> None:
    assert ha.identify(h)[0] == scheme


def test_strong_hashes_have_no_findings() -> None:
    for h in (argon2id(19456, 2), argon2id(47104, 1), bcrypt(10), "$y$j9T$s$h",
              "$scrypt$ln=17,r=8,p=1$c2FsdA$aGFzaA", "$pbkdf2-sha256$600000$c2FsdA$aGFzaA"):
        acc = audit_one(h)
        assert acc.findings == [] and acc.rating == "STRONG", h


def test_weak_params() -> None:
    assert rules(audit_one(bcrypt(8))) == {"WEAK_PARAMS"}
    assert "4x too fast" in audit_one(bcrypt(8)).findings[0].detail
    assert rules(audit_one(argon2id(4096, 3))) == {"WEAK_PARAMS"}
    assert rules(audit_one("$scrypt$ln=14,r=8,p=1$c2FsdA$aGFzaA")) == {"WEAK_PARAMS"}
    assert rules(audit_one("$pbkdf2-sha256$100000$c2FsdA$aGFzaA")) == {"WEAK_PARAMS"}
    assert audit_one(bcrypt(8)).rating == "WEAK"


def test_owasp_argon2_table_alternatives() -> None:
    assert audit_one(argon2id(12288, 3)).findings == []
    assert audit_one(argon2id(7168, 5)).findings == []
    assert rules(audit_one(argon2id(7168, 4))) == {"WEAK_PARAMS"}


def test_legacy_and_broken() -> None:
    sha512 = audit_one(f"$6$rounds=656000$abcdefgh${filler(86)}")
    assert rules(sha512) == {"LEGACY_SCHEME"} and sha512.params["rounds"] == 656000
    assert sha512.rating == "LEGACY"
    md5c = audit_one(f"$1$abcdefgh${filler(22)}")
    assert rules(md5c) == {"BROKEN_SCHEME"} and md5c.rating == "BROKEN"


def test_unsalted_and_ldap() -> None:
    raw = hashlib.md5(b"pw").hexdigest()
    assert rules(audit_one(raw)) == {"UNSALTED_FAST_HASH"}
    sha_b64 = base64.b64encode(hashlib.sha1(b"pw").digest()).decode()
    assert rules(audit_one("{SHA}" + sha_b64)) == {"UNSALTED_FAST_HASH"}
    assert rules(audit_one("{SSHA}" + sha_b64 + "c2FsdA==")) == {"BROKEN_SCHEME"}


def test_plaintext_and_empty() -> None:
    assert rules(audit_one("hunter2")) == {"PLAINTEXT_SUSPECT"}
    assert rules(audit_one("")) == {"EMPTY_PASSWORD"}


def test_shared_hash_detected() -> None:
    h = hashlib.md5(b"same").hexdigest()
    report = ha.audit_lines([f"a:{h}", f"b:{h}", f"c:{bcrypt(12)}"])
    shared = [a.user for a in report.accounts if "SHARED_HASH" in rules(a)]
    assert shared == ["a", "b"]


def test_locked_comments_and_shadow_fields() -> None:
    lines = ["# comment", "", "svc:*", "nobody:!!:19000:0:99999:7:::",
             f"root:{bcrypt(12)}:19000:0:99999:7:::", f"old:!{bcrypt(12)[:-1]}Z"]
    report = ha.audit_lines(lines)
    assert report.skipped == ["svc", "nobody"]
    assert [a.user for a in report.accounts] == ["root", "old"]
    assert all(a.rating == "STRONG" for a in report.accounts)


def test_score_and_verdict() -> None:
    assert ha.audit_lines([f"a:{bcrypt(12)}"]).verdict == "PASS"
    warn = ha.audit_lines([f"a:{bcrypt(12)}", f"b:$6$salt${filler(86)}"])
    assert warn.verdict == "WARN" and warn.score == round(100 * 15 / 80)
    fail = ha.audit_lines([f"a:{hashlib.md5(b'p').hexdigest()}"])
    assert fail.verdict == "FAIL" and fail.score == 100
    assert ha.audit_lines([]).score == 0


def test_example_file_and_cli(capsys: pytest.CaptureFixture[str]) -> None:
    example = Path(__file__).resolve().parents[1] / "examples" / "users.txt"
    assert ha.main([str(example)]) == 2
    out = capsys.readouterr().out
    assert "Risk: 61/100  verdict: FAIL" in out
    assert ha.main([str(example), "--json"]) == 2
    data = json.loads(capsys.readouterr().out)
    assert data["score"] == 61 and data["skipped"] == ["svc_backup"]
    assert {a["user"]: a["rating"] for a in data["accounts"]}["alice"] == "STRONG"


def test_missing_file(tmp_path: Path) -> None:
    assert ha.main([str(tmp_path / "nope.txt")]) == 3
