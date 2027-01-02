import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import vuln_matcher as vm  # noqa: E402

EXAMPLES = ROOT / "examples"


@pytest.mark.parametrize(
    "lower, higher",
    [
        ("1.0.dev1", "1.0a1"),
        ("1.0a1", "1.0a2"),
        ("1.0a2", "1.0b1"),
        ("1.0b1", "1.0rc1"),
        ("1.0rc1", "1.0"),
        ("1.0", "1.0.post1"),
        ("1.0.post1", "1.0.1"),
        ("1.9", "1.10"),
        ("2.0", "1!0.1"),
        ("1.0.post1.dev1", "1.0.post1"),
    ],
)
def test_pep440_ordering(lower, higher):
    assert vm.compare(lower, higher) == -1
    assert vm.compare(higher, lower) == 1


def test_equal_versions_and_spellings():
    assert vm.compare("1.0", "1.0.0") == 0
    assert vm.compare("v2.1", "2.1") == 0
    assert vm.compare("1.0-1", "1.0.post1") == 0
    assert vm.compare("1.0RC1", "1.0rc1") == 0


def test_invalid_version():
    with pytest.raises(ValueError):
        vm.version_key("not-a-version")


def test_normalize_name():
    assert vm.normalize_name("Acme_YAML") == "acme-yaml"
    assert vm.normalize_name("a.b__c") == "a-b-c"


def test_parse_requirements():
    reqs = vm.parse_requirements(
        "# comment\n-r base.txt\nfoo==1.2 ; python_version>'3'\nBar[extra]==2.0\nbaz>=1\nqux==1.*\n"
    )
    assert [(r.name, r.version) for r in reqs] == [
        ("foo", "1.2"), ("bar", "2.0"), ("baz", None), ("qux", None)
    ]
    assert reqs[0].line == 3


def ev(*pairs):
    return list(pairs)


def test_range_fixed_is_exclusive():
    events = ev(("introduced", "0"), ("fixed", "2.5.0"))
    assert vm.in_range("2.4.9", events) == (True, "2.5.0")
    assert vm.in_range("2.5.0", events) == (False, None)


def test_range_last_affected_is_inclusive():
    events = ev(("introduced", "0"), ("last_affected", "0.9.3"))
    assert vm.in_range("0.9.3", events) == (True, None)
    assert vm.in_range("0.9.4", events) == (False, None)


def test_range_prerelease_is_before_fix():
    events = ev(("introduced", "2.1.0"), ("fixed", "3.0.0"))
    assert vm.in_range("3.0.0rc1", events)[0]
    assert not vm.in_range("2.0.9", events)[0]


def test_multiple_intervals_unsorted_events():
    events = ev(("fixed", "2.0.3"), ("introduced", "2.0"), ("fixed", "1.9.1"), ("introduced", "1.0"))
    assert vm.in_range("1.9.0.post1", events) == (True, "1.9.1")
    assert vm.in_range("1.9.5", events) == (False, None)
    assert vm.in_range("2.0.1", events) == (True, "2.0.3")
    assert vm.in_range("0.9", events) == (False, None)


def load_example():
    reqs = vm.parse_requirements((EXAMPLES / "requirements.txt").read_text())
    advs = vm.load_advisories(json.loads((EXAMPLES / "advisories.json").read_text()))
    return vm.match(reqs, advs)


def test_example_findings():
    findings, unpinned = load_example()
    got = {(f.package, f.advisory, f.severity, f.fixed_in) for f in findings}
    assert got == {
        ("acme-yaml", "DLAB-2027-0002", "CRITICAL", "5.4"),
        ("acme-auth", "DLAB-2027-0005", "HIGH", "1.9.1"),
        ("acme-crypto", "DLAB-2027-0003", "MODERATE", "3.0.0"),
        ("acme-parser", "DLAB-2027-0006", "MODERATE", None),
        ("acme-http", "DLAB-2027-0001", "LOW", "2.5.0"),
    }
    assert findings[0].severity == "CRITICAL"
    assert [r.name for r in unpinned] == ["acme-log"]
    assert vm.risk_score(findings, len(unpinned)) == 88


def test_non_pypi_ranges_ignored():
    advs = vm.load_advisories(json.loads((EXAMPLES / "advisories.json").read_text()))
    assert all(a.package != "acme-cache" or a.ranges[0][-1] == ("fixed", "3.2.0") for a in advs)
    assert sum(a.package == "acme-cache" for a in advs) == 1


def test_explicit_versions_list():
    advs = vm.load_advisories([{
        "id": "X-1", "affected": [{"package": {"name": "pkg"}, "versions": ["1.0", "1.1"]}],
    }])
    findings, _ = vm.match(vm.parse_requirements("pkg==1.0.0\n"), advs)
    assert [f.advisory for f in findings] == ["X-1"]
    assert findings[0].severity == "MODERATE"


def test_cli_exit_codes(tmp_path, capsys):
    req, db = str(EXAMPLES / "requirements.txt"), str(EXAMPLES / "advisories.json")
    assert vm.main(["check", req, db]) == 1
    assert "risk 88/100" in capsys.readouterr().out
    assert vm.main(["check", req, db, "--fail-on", "CRITICAL"]) == 1
    clean = tmp_path / "req.txt"
    clean.write_text("acme-yaml==5.4\nacme-http==3.0\n")
    assert vm.main(["check", str(clean), db, "--fail-on", "LOW"]) == 0
    assert vm.main(["check", str(tmp_path / "missing.txt"), db]) == 2
    assert vm.main(["check", str(clean), db, "--json"]) == 0


def test_cli_json(capsys):
    vm.main(["check", str(EXAMPLES / "requirements.txt"), str(EXAMPLES / "advisories.json"), "--json"])
    data = json.loads(capsys.readouterr().out)
    assert data["risk"] == 88
    assert len(data["findings"]) == 5


def test_fail_on_threshold(tmp_path):
    req = tmp_path / "r.txt"
    req.write_text("acme-http==2.4.1\n")
    db = str(EXAMPLES / "advisories.json")
    assert vm.main(["check", str(req), db, "--fail-on", "LOW"]) == 1
    assert vm.main(["check", str(req), db, "--fail-on", "MODERATE"]) == 0


def test_cli_compare(capsys):
    assert vm.main(["compare", "3.0.0rc1", "3.0.0"]) == 0
    assert capsys.readouterr().out.strip() == "3.0.0rc1 < 3.0.0"
    assert vm.main(["compare", "x", "1"]) == 2
