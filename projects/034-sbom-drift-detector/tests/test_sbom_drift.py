import hashlib
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import sbom_drift as sd  # noqa: E402

EXAMPLES = ROOT / "examples"


def comp(name, ver, lic="MIT", seed=None, repo=None, hashed=True):
    purl = f"pkg:pypi/{name}@{ver}" + (f"?repository_url={repo}" if repo else "")
    c = {"type": "library", "name": name, "version": ver, "purl": purl,
         "licenses": [{"license": {"id": lic}}]}
    if hashed:
        c["hashes"] = [{"alg": "SHA-256",
                        "content": hashlib.sha256((seed or f"{name}-{ver}").encode()).hexdigest()}]
    return c


def write(tmp_path, name, comps):
    p = tmp_path / name
    p.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": comps}))
    return p


def rules(before, after, tmp_path):
    b = sd.load_sbom(write(tmp_path, "b.json", before))
    a = sd.load_sbom(write(tmp_path, "a.json", after))
    return [(f.rule, f.severity) for f in sd.diff_sboms(b, a)]


def test_identical_sboms_have_no_findings(tmp_path):
    c = [comp("requests", "2.31.0"), comp("flask", "3.0.0")]
    assert rules(c, c, tmp_path) == []


def test_same_version_new_hash_is_critical(tmp_path):
    r = rules([comp("certifi", "1.0")], [comp("certifi", "1.0", seed="evil")], tmp_path)
    assert r == [("SAME_VERSION_NEW_HASH", "critical")]


def test_downgrade_upgrade_and_major_bump(tmp_path):
    before = [comp("urllib3", "2.0.7"), comp("requests", "2.31.0"), comp("flask", "2.3.3")]
    after = [comp("urllib3", "1.26.18"), comp("requests", "2.32.3"), comp("flask", "3.0.3")]
    r = rules(before, after, tmp_path)
    assert ("DOWNGRADE", "high") in r
    assert ("UPGRADE", "info") in r
    assert ("MAJOR_BUMP", "low") in r


def test_version_ordering_is_numeric():
    assert sd.version_tuple("1.10.0") > sd.version_tuple("1.9.9")
    assert sd.version_tuple("2.0.0rc1") > sd.version_tuple("1.99")
    assert sd.version_tuple("v3.1") == sd.version_tuple("3.1")


def test_index_change_detected(tmp_path):
    r = rules([comp("pyyaml", "6.0.1")],
              [comp("pyyaml", "6.0.1", repo="https://mirror.example/simple")], tmp_path)
    assert r == [("INDEX_CHANGED", "high")]


def test_new_component_without_hash_and_copyleft(tmp_path):
    r = rules([], [comp("fastjsonx", "0.9.1", lic="GPL-3.0-only", hashed=False)], tmp_path)
    assert set(r) == {("NEW_COMPONENT", "medium"), ("MISSING_HASH", "low"),
                      ("COPYLEFT_LICENSE", "high")}


def test_license_change_permissive_is_medium(tmp_path):
    r = rules([comp("lib", "1.0", lic="MIT")], [comp("lib", "1.0", lic="Apache-2.0")], tmp_path)
    assert r == [("LICENSE_CHANGED", "medium")]


def test_license_change_to_agpl_is_high(tmp_path):
    r = rules([comp("lib", "1.0", lic="MIT")], [comp("lib", "1.0", lic="AGPL-3.0-only")], tmp_path)
    assert r == [("COPYLEFT_LICENSE", "high")]


def test_removed_component_is_info(tmp_path):
    r = rules([comp("colorama", "0.4.6")], [], tmp_path)
    assert r == [("REMOVED_COMPONENT", "info")]


def test_name_normalisation_matches_across_spellings(tmp_path):
    r = rules([comp("Foo_Bar", "1.0", seed="s")], [comp("foo-bar", "1.0", seed="s")], tmp_path)
    assert r == []


def test_parse_purl():
    key, ver, repo = sd.parse_purl("pkg:pypi/PyYAML@6.0.1?repository_url=https://x.example/s")
    assert (key, ver, repo) == ("pypi/pyyaml", "6.0.1", "https://x.example/s")


def test_score_and_verdict():
    f = [sd.Finding("X", "critical", "a", ""), sd.Finding("Y", "high", "b", "")]
    assert sd.risk_score(f) == 60
    assert sd.verdict(60) == "BLOCK RELEASE"
    assert sd.verdict(13) == "REVIEW"
    assert sd.verdict(0) == "NO RISKY DRIFT"


def test_example_files_cli(capsys):
    code = sd.main([str(EXAMPLES / "before.json"), str(EXAMPLES / "after.json")])
    out = capsys.readouterr().out
    assert code == 1
    assert "SAME_VERSION_NEW_HASH certifi 2023.7.22" in out
    assert "risk 100/100 BLOCK RELEASE" in out
    assert out.splitlines()[1].lstrip().startswith("CRITICAL")


def test_fail_on_threshold(capsys):
    args = [str(EXAMPLES / "before.json"), str(EXAMPLES / "before.json"), "--fail-on", "info"]
    assert sd.main(args) == 0


def test_json_output(capsys):
    sd.main([str(EXAMPLES / "before.json"), str(EXAMPLES / "after.json"), "--json"])
    data = json.loads(capsys.readouterr().out)
    assert data["score"] == 100
    assert len(data["findings"]) == 10


@pytest.mark.parametrize("content", ["not json", json.dumps({"bomFormat": "SPDX"})])
def test_bad_input_exit_2(tmp_path, content):
    p = tmp_path / "bad.json"
    p.write_text(content)
    assert sd.main([str(p), str(p)]) == 2
