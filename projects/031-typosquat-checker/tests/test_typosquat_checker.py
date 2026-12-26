"""Tests for the Dependency Typosquat Checker."""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import typosquat_checker as tc  # noqa: E402

EXAMPLES = ROOT / "examples"


def rule(name: str) -> str | None:
    hit = tc.classify(name, tc.POPULAR)
    return hit[0] if hit else None


def test_popular_names_are_clean() -> None:
    for name in ("requests", "Requests", "scikit_learn", "python.dateutil", "PyYAML"):
        assert rule(name) is None


def test_separator_confusion() -> None:
    assert tc.classify("scikitlearn", tc.POPULAR)[:2] == ("T1", "scikit-learn")


def test_one_edit_kinds() -> None:
    assert tc.classify("reqeusts", tc.POPULAR)[2].endswith("(swapped letters)")
    assert tc.classify("requets", tc.POPULAR)[2].endswith("(missing letter)")
    assert tc.classify("torchh", tc.POPULAR)[2].endswith("(extra letter)")
    assert tc.classify("pandaz", tc.POPULAR)[2].endswith("(wrong letter)")


def test_lookalike_characters() -> None:
    assert tc.classify("djang0", tc.POPULAR)[:2] == ("T4", "django")
    assert tc.classify("crypt0graphy", tc.POPULAR)[:2] == ("T4", "cryptography")
    assert tc.classify("rnypy", tc.POPULAR)[:2] == ("T4", "mypy")


def test_affix_squatting() -> None:
    assert tc.classify("pandas-python", tc.POPULAR)[:2] == ("T5", "pandas")
    assert tc.classify("py-redis", tc.POPULAR)[:2] == ("T5", "redis")


def test_two_edits_only_for_long_names() -> None:
    assert tc.classify("tensrflw", tc.POPULAR)[:2] == ("T3", "tensorflow")
    assert rule("flaskxy") is None  # 'flask' is too short for a 2-edit match


def test_non_ascii_homoglyph() -> None:
    cyrillic_y = "nump" + "\u0443"
    assert tc.classify(cyrillic_y, tc.POPULAR)[:2] == ("T6", "numpy")


def test_unrelated_name_is_clean() -> None:
    assert rule("my-internal-billing-lib") is None


def test_edit_distance_osa() -> None:
    assert tc.edit_distance("ab", "ba") == 1
    assert tc.edit_distance("kitten", "sitting") == 3  # capped at limit + 1
    assert tc.edit_distance("requests", "requests") == 0


def test_parse_requirements_skips_options_and_urls() -> None:
    text = "# c\n-r other.txt\n-e .\nrequests[socks]>=2 ; python_version>'3'\nhttps://x.test/p.whl\nflask # web\n"
    assert tc.parse_requirements(text) == [("requests", 4), ("flask", 6)]


def test_parse_pyproject_includes_optional() -> None:
    deps = tc.parse_pyproject((EXAMPLES / "pyproject.toml").read_text())
    names = [n for n, _ in deps]
    assert names == ["fastapi", "pydantic", "uvicron", "pytest", "python-black"]
    assert dict(deps)["uvicron"] == 7


def test_allow_list_and_score() -> None:
    deps = [("reqeusts", 1), ("pandas-python", 2), ("flask", 3)]
    findings = tc.check(deps)
    assert tc.risk_score(findings) == 35
    assert tc.verdict(findings) == "LIKELY TYPOSQUAT"
    assert tc.check(deps, allow=frozenset({"reqeusts"}))[0].rule == "T5"
    assert tc.verdict(tc.check([("pandas-python", 1)])) == "SUSPICIOUS"


def test_cli_example_exit_codes(capsys) -> None:
    assert tc.main([str(EXAMPLES / "requirements.txt")]) == 1
    out = capsys.readouterr().out
    assert "Risk score: 100/100  verdict: LIKELY TYPOSQUAT (5 HIGH, 1 MEDIUM)" in out
    assert tc.main([str(EXAMPLES / "clean_requirements.txt")]) == 0


def test_cli_fail_on_medium(tmp_path, capsys) -> None:
    req = tmp_path / "r.txt"
    req.write_text("pandas-python==1.0\n")
    assert tc.main([str(req)]) == 0
    assert tc.main([str(req), "--fail-on", "MEDIUM", "--json"]) == 1
    out = capsys.readouterr().out
    data = json.loads(out[out.index("{"):])
    assert data["findings"][0]["rule"] == "T5"


def test_cli_errors(tmp_path) -> None:
    assert tc.main([str(tmp_path / "missing.txt")]) == 2
    empty = tmp_path / "empty.txt"
    empty.write_text("# nothing\n")
    assert tc.main([str(empty)]) == 2
