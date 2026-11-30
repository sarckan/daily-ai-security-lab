from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from csp_auditor import audit_header, main, parse_policy  # noqa: E402

SAFE_TAIL = "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; report-to csp"


def rules(header: str) -> set[str]:
    return {f.rule for f in audit_header(header).findings}


def test_parse_strips_prefix_and_lowercases_names() -> None:
    p = parse_policy("Content-Security-Policy: Default-Src 'self'; SCRIPT-SRC 'self' https://a.example")
    assert p == {"default-src": ["'self'"], "script-src": ["'self'", "https://a.example"]}


def test_first_duplicate_directive_wins() -> None:
    p = parse_policy("script-src 'self'; script-src *")
    assert p["script-src"] == ["'self'"]


def test_missing_script_restriction_is_critical() -> None:
    assert "CSP001" in rules("img-src 'self'")


def test_unsafe_inline_flagged_without_nonce() -> None:
    assert "CSP002" in rules(f"script-src 'self' 'unsafe-inline'; {SAFE_TAIL}")


def test_unsafe_inline_ignored_when_nonce_present() -> None:
    assert "CSP002" not in rules(f"script-src 'nonce-abc' 'unsafe-inline'; {SAFE_TAIL}")


def test_unsafe_eval_flagged() -> None:
    assert "CSP003" in rules(f"script-src 'self' 'unsafe-eval'; {SAFE_TAIL}")


@pytest.mark.parametrize("src", ["*", "https:", "data:", "http://*"])
def test_wildcard_sources(src: str) -> None:
    assert "CSP004" in rules(f"script-src {src}; {SAFE_TAIL}")


def test_default_src_fallback_is_used_for_scripts() -> None:
    found = audit_header(f"default-src *; {SAFE_TAIL}").findings
    assert any(f.rule == "CSP004" and f.directive == "default-src" for f in found)


def test_gadget_cdn_flagged() -> None:
    assert "CSP005" in rules(f"script-src 'self' https://cdn.jsdelivr.net/npm/; {SAFE_TAIL}")


def test_strict_dynamic_with_nonce_ignores_host_allowlist() -> None:
    header = f"script-src 'nonce-abc' 'strict-dynamic' https: https://unpkg.com; {SAFE_TAIL}"
    assert rules(header) == set()


def test_missing_hardening_directives() -> None:
    assert {"CSP006", "CSP007", "CSP008", "CSP011"} <= rules("script-src 'self'")


def test_object_src_none_via_default_src() -> None:
    assert "CSP006" not in rules("default-src 'none'; script-src 'self'")


def test_http_source_and_typo() -> None:
    found = rules(f"script-src 'self' http://cdn.example.com; frame-ancestor 'none'; {SAFE_TAIL}")
    assert {"CSP009", "CSP010"} <= found


def test_strict_policy_scores_a() -> None:
    report = audit_header((ROOT / "examples" / "strict_policy.txt").read_text())
    assert report.findings == [] and report.risk == 0 and report.grade == "A"


def test_weak_policy_scores_f() -> None:
    report = audit_header((ROOT / "examples" / "weak_policy.txt").read_text())
    assert report.risk == 100 and report.grade == "F"
    assert {"CSP002", "CSP003", "CSP005", "CSP006", "CSP009", "CSP010"} <= {f.rule for f in report.findings}


def test_cli_exit_codes_and_json(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(ROOT / "examples" / "strict_policy.txt")]) == 0
    assert main([str(ROOT / "examples" / "weak_policy.txt")]) == 1
    capsys.readouterr()
    assert main(["--json", "--fail-on", "low", "--policy", "script-src 'self'"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["grade"] in {"B", "C", "D", "F"} and data["findings"]
    assert main(["--policy", "   "]) == 2
    assert main([str(ROOT / "missing.txt")]) == 2
