"""Tests for the SSH Server Config Auditor. Configs are small inline strings."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import sshd_auditor as sa  # noqa: E402

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
CLEAN = """PasswordAuthentication no
KbdInteractiveAuthentication no
MaxAuthTries 3
LoginGraceTime 30
ClientAliveInterval 300
AllowGroups ssh-users
"""


def rules(text: str) -> set[str]:
    return {f.rule for f in sa.audit_text(text).findings}


def test_clean_baseline_has_no_findings() -> None:
    report = sa.audit_text(CLEAN)
    assert report.findings == []
    assert (report.score, report.grade, report.exit_code) == (0, "A", 0)


def test_defaults_apply_when_keywords_are_absent() -> None:
    found = {f.rule: f for f in sa.audit_text("Port 22\n").findings}
    assert {"PASSWORD_AUTH", "MAX_AUTH_TRIES", "LOGIN_GRACE_TIME",
            "NO_IDLE_TIMEOUT", "NO_ACCESS_LIST"} <= set(found)
    assert found["PASSWORD_AUTH"].line == 0 and "(default)" in found["PASSWORD_AUTH"].detail
    assert "ROOT_LOGIN" not in found          # default is prohibit-password


def test_first_value_wins_and_duplicate_is_noted() -> None:
    report = sa.audit_text(CLEAN + "PermitRootLogin yes\nPermitRootLogin no\n")
    root = [f for f in report.findings if f.rule == "ROOT_LOGIN"]
    assert len(root) == 1 and root[0].line == 7
    assert any("L8" in n and "L7 set it first" in n for n in report.notes)
    assert "ROOT_LOGIN" not in rules(CLEAN + "PermitRootLogin no\nPermitRootLogin yes\n")


def test_keywords_are_case_insensitive_and_accept_equals() -> None:
    assert "ROOT_LOGIN" in rules(CLEAN + "PERMITROOTLOGIN=yes\n")
    assert "X11_FORWARDING" in rules(CLEAN + "x11forwarding  yes\n")


@pytest.mark.parametrize("line, rule", [
    ("PermitEmptyPasswords yes", "EMPTY_PASSWORDS"),
    ("Protocol 2,1", "PROTOCOL_1"),
    ("Ciphers aes256-ctr,aes128-cbc", "WEAK_CIPHER"),
    ("Ciphers +arcfour", "WEAK_CIPHER"),
    ("KexAlgorithms diffie-hellman-group1-sha1", "WEAK_KEX"),
    ("KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1", "WEAK_KEX"),
    ("MACs hmac-sha1", "WEAK_MAC"),
    ("HostKeyAlgorithms ssh-ed25519,ssh-dss", "WEAK_KEY_ALG"),
    ("PubkeyAcceptedKeyTypes ssh-rsa", "WEAK_KEY_ALG"),
    ("GatewayPorts yes", "NETWORK_PIVOT"),
    ("LoginGraceTime 0", "LOGIN_GRACE_TIME"),
])
def test_rules_fire(line: str, rule: str) -> None:
    assert rule in rules(line + "\n" + CLEAN)


@pytest.mark.parametrize("line", [
    "Ciphers -aes128-cbc",
    "Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
    "MACs hmac-sha2-256-etm@openssh.com",
    "HostKeyAlgorithms rsa-sha2-512,ssh-ed25519",
    "LoginGraceTime 1m",
    "PermitRootLogin prohibit-password",
])
def test_safe_values_do_not_fire(line: str) -> None:
    assert sa.audit_text(line + "\n" + CLEAN).findings == []


def test_tunnel_ignored_when_forwarding_disabled() -> None:
    assert "NETWORK_PIVOT" not in rules(CLEAN + "PermitTunnel yes\nAllowTcpForwarding no\n")


def test_pam_keyboard_interactive_bypass() -> None:
    text = "PasswordAuthentication no\nUsePAM yes\nAllowUsers ops\n"
    assert "PAM_PASSWORDS" in rules(text)
    assert "PAM_PASSWORDS" not in rules(text + "ChallengeResponseAuthentication no\n")


def test_time_parsing() -> None:
    assert sa.seconds("1m30s") == 90 and sa.seconds("2m") == 120 and sa.seconds("45") == 45


def test_match_block_findings_carry_condition_and_line() -> None:
    text = CLEAN + "Match User backup\n    PasswordAuthentication yes\n"
    report = sa.audit_text(text)
    [f] = report.findings
    assert (f.rule, f.line, f.scope) == ("PASSWORD_AUTH", 8, "Match User backup")
    assert report.blocks[1].condition == "User backup"


def test_global_findings_are_not_repeated_per_match_block() -> None:
    text = CLEAN + "X11Forwarding yes\nMatch Group a\n  ForceCommand true\nMatch all\n  Banner none\n"
    assert [f.rule for f in sa.audit_text(text).findings] == ["X11_FORWARDING"]


def test_include_is_noted_not_followed() -> None:
    report = sa.audit_text(CLEAN + "Include /etc/ssh/sshd_config.d/*.conf\n")
    assert report.findings == [] and "not followed" in report.notes[0]


def test_score_grade_and_critical_cap() -> None:
    one_crit = sa.audit_text(CLEAN + "PermitRootLogin yes\n")
    assert (one_crit.score, one_crit.grade, one_crit.exit_code) == (40, "D", 1)
    medium = sa.audit_text(CLEAN + "X11Forwarding yes\n")
    assert (medium.score, medium.grade, medium.exit_code) == (8, "A", 0)


def test_examples_and_cli(capsys: pytest.CaptureFixture[str]) -> None:
    assert sa.main([str(EXAMPLES / "sshd_config")]) == 2
    out = capsys.readouterr().out
    assert "Risk: 100/100  grade: F" in out and "[Match User backup]" in out
    assert sa.main([str(EXAMPLES / "sshd_config.hardened"), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["grade"] == "A" and data["findings"] == []
    assert sa.main([str(EXAMPLES / "missing")]) == 3
