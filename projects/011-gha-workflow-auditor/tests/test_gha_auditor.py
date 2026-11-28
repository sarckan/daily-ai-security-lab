"""Tests for the GitHub Actions Workflow Auditor."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from gha_auditor import audit_path, audit_text, main  # noqa: E402

SHA = "a" * 40


def wf(steps: str, on: str = "push", perms: str = "permissions:\n  contents: read\n",
       runs_on: str = "ubuntu-latest") -> str:
    return (f"on: {on}\n{perms}jobs:\n  build:\n    runs-on: {runs_on}\n    steps:\n"
            + steps)


def rules(text: str) -> list[tuple[str, str]]:
    return [(f.rule, f.severity) for f in audit_text(text).findings]


def test_pinned_sha_is_clean() -> None:
    assert rules(wf(f"      - uses: actions/checkout@{SHA}\n")) == []


@pytest.mark.parametrize("uses,sev", [
    ("actions/checkout@v4", "low"),
    ("some-org/tool@v1.2.0", "medium"),
    ("some-org/tool@main", "high"),
    ("some-org/tool", "high"),
    ("docker://alpine:3.20", "medium"),
])
def test_unpinned_actions(uses: str, sev: str) -> None:
    assert rules(wf(f"      - uses: {uses}\n")) == [("GHA001", sev)]


def test_local_action_and_docker_digest_are_ok() -> None:
    steps = "      - uses: ./.github/actions/setup\n      - uses: docker://alpine@sha256:abc\n"
    assert rules(wf(steps)) == []


def test_script_injection_detected_with_line() -> None:
    text = wf('      - run: echo "${{ github.event.issue.title }}"\n')
    rep = audit_text(text)
    assert [(f.rule, f.line) for f in rep.findings] == [("GHA002", 8)]


def test_trusted_expression_is_not_injection() -> None:
    assert rules(wf('      - run: echo "${{ github.sha }} ${{ matrix.os }}"\n')) == []


def test_env_indirection_is_safe() -> None:
    steps = ("      - env:\n          T: ${{ github.event.pull_request.title }}\n"
             '        run: echo "$T"\n')
    assert rules(wf(steps)) == []


def test_head_ref_is_untrusted() -> None:
    assert rules(wf("      - run: git push origin ${{ github.head_ref }}\n")) == [("GHA002", "high")]


def test_pwn_request_is_critical() -> None:
    steps = (f"      - uses: actions/checkout@{SHA}\n        with:\n"
             "          ref: ${{ github.event.pull_request.head.sha }}\n")
    assert ("GHA003", "critical") in rules(wf(steps, on="pull_request_target"))
    # Same checkout under plain pull_request has no privileged token.
    assert rules(wf(steps, on="pull_request")) == []


def test_permissions() -> None:
    step = f"      - uses: actions/checkout@{SHA}\n"
    assert rules(wf(step, perms="permissions: write-all\n")) == [("GHA004", "high")]
    assert rules(wf(step, perms="")) == [("GHA004", "low")]


def test_secret_echo_and_curl_pipe() -> None:
    steps = ('      - run: echo "${{ secrets.TOKEN }}"\n'
             "      - run: curl -fsSL https://example.com/i.sh | sudo bash\n")
    assert sorted(rules(wf(steps))) == [("GHA005", "high"), ("GHA006", "medium")]


def test_self_hosted_on_pull_request() -> None:
    step = f"      - uses: actions/checkout@{SHA}\n"
    assert rules(wf(step, on="pull_request", runs_on="[self-hosted, linux]")) == [("GHA007", "medium")]
    assert rules(wf(step, on="push", runs_on="self-hosted")) == []


def test_risk_score_capped_and_ordered() -> None:
    rep = audit_text((ROOT / "examples" / "risky.yml").read_text())
    assert rep.risk == 100
    assert rep.findings[0].rule == "GHA003"
    assert rep.worst() == "critical"
    assert len(rep.findings) == 7


def test_example_files_and_exit_codes(capsys: pytest.CaptureFixture[str]) -> None:
    assert audit_path(ROOT / "examples" / "hardened.yml")[0].findings == []
    assert main([str(ROOT / "examples" / "hardened.yml")]) == 0
    assert main([str(ROOT / "examples" / "risky.yml")]) == 1
    assert main(["--fail-on", "critical", str(ROOT / "examples")]) == 1
    capsys.readouterr()


def test_invalid_input_exit_2(tmp_path: Path) -> None:
    bad = tmp_path / "x.yml"
    bad.write_text("just: a mapping\n")
    assert main([str(bad)]) == 2
    assert main([str(tmp_path / "missing.yml")]) == 2


def test_json_output(capsys: pytest.CaptureFixture[str]) -> None:
    import json
    main(["--json", str(ROOT / "examples" / "risky.yml")])
    data = json.loads(capsys.readouterr().out)
    assert data[0]["risk"] == 100 and data[0]["findings"][0]["rule"] == "GHA003"
