import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from cors_auditor import Policy, audit, is_trusted, main, make_probes  # noqa: E402


def rules(report):
    return {f.rule for f in report.findings}


def test_strong_policy_is_clean():
    data = json.loads((ROOT / "examples/strong_policy.json").read_text())
    report = audit(Policy.from_dict(data))
    assert report.findings == []
    assert report.score == 0 and report.grade == "A" and report.exit_code == 0


def test_weak_policy_finds_bypasses():
    data = json.loads((ROOT / "examples/weak_policy.json").read_text())
    report = audit(Policy.from_dict(data))
    bypassed = {f.origin for f in report.findings if f.rule == "CORS004"}
    assert bypassed == {
        "https://shop.example.attacker.test",
        "https://attackershop.example",
        "https://shopxexample",
    }
    assert {"CORS003", "CORS006", "CORS007", "CORS010", "CORS008", "CORS011"} <= rules(report)
    assert report.grade == "F" and report.exit_code == 2


def test_reflection_with_credentials_is_critical():
    report = audit(Policy(reflect_origin=True, allow_credentials=True, trusted=["a.test"]))
    f = [f for f in report.findings if f.rule == "CORS002"][0]
    assert f.severity == "CRITICAL"
    assert "CORS004" not in rules(report)  # covered by the reflection finding


def test_wildcard_with_and_without_credentials():
    assert "CORS001" in rules(audit(Policy(allow_origins=["*"], allow_credentials=True)))
    plain = audit(Policy(allow_origins=["*"]))
    assert rules(plain) == {"CORS012"} and plain.exit_code == 0


def test_bypass_without_credentials_is_high():
    report = audit(Policy(allow_origin_regex=r"https://a\.test", trusted=["a.test"]))
    sev = {f.severity for f in report.findings if f.rule == "CORS004"}
    assert sev == {"HIGH"}


def test_fullmatch_regex_blocks_suffix():
    p = Policy(allow_origin_regex=r"https://a\.test", regex_mode="fullmatch", trusted=["a.test"])
    assert p.allows("https://a.test")
    assert not p.allows("https://a.test.attacker.test")
    assert audit(p).findings == []


def test_http_origin_flagged():
    report = audit(Policy(allow_origins=["http://a.test"]))
    assert "CORS005" in rules(report) and report.exit_code == 2


def test_is_trusted_and_probes():
    assert is_trusted("https://x.a.test", ["a.test"])
    assert not is_trusted("https://xa.test", ["a.test"])
    assert not is_trusted("http://a.test", ["a.test"])
    origins = {p.origin for p in make_probes(Policy(trusted=["a.test"]))}
    assert {"null", "https://a.test.attacker.test", "https://attackera.test", "https://axtest"} <= origins


def test_invalid_config(tmp_path, capsys):
    bad = tmp_path / "p.json"
    bad.write_text('{"regex_mode": "nope"}')
    assert main([str(bad)]) == 3
    bad.write_text('{"allow_origin_regex": "("}')
    assert main([str(bad)]) == 3


def test_cli_json(capsys):
    code = main([str(ROOT / "examples/weak_policy.json"), "--json"])
    out = json.loads(capsys.readouterr().out)
    assert code == 2 and out["grade"] == "F" and out["score"] == 100


@pytest.mark.parametrize("mode", ["match", "search"])
def test_unanchored_regex_rule(mode):
    p = Policy(allow_origin_regex=r"https://a\.test", regex_mode=mode)
    assert "CORS007" in rules(audit(p))
