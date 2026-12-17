"""Tests for the ReDoS checker."""

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import automaton  # noqa: E402
from redos_checker import analyse, extract, main  # noqa: E402

EXAMPLE = ROOT / "examples" / "validators.py"


@pytest.mark.parametrize("pattern", [
    r"(a+)+$", r"(a*)*$", r"(a|a)*$", r"(a|aa)+$", r"^(\w+\s?)+$", r"(\d+|\w+)*-",
    r"(a{1,3})*b", r"(a(?:b?)?)*$", r"(x+x+)+y", r"(a*?)*?b",
])
def test_exponential_patterns(pattern: str) -> None:
    result = analyse(pattern)
    assert result.verdict == "EXPONENTIAL"
    assert result.paths[2] > 1000 * result.paths[0]


@pytest.mark.parametrize("pattern", [r"^a*[ab]*c", r"^\s*(.*)\s*$", r"^\d+\d+$", r"^.*a.*a.*$b"])
def test_polynomial_patterns(pattern: str) -> None:
    assert analyse(pattern).verdict == "POLYNOMIAL"


@pytest.mark.parametrize("pattern", [
    r"^[a-z0-9]+(-[a-z0-9]+)*$", r"(a*b)*c", r"(a|b)*c", r"^\d{4}-\d{2}$", r"a+b+c+$",
    r"(?:a{4}b|a{5}b)*$", r"", r"(a+)+",  # the last one always matches, so it never backtracks
])
def test_safe_patterns(pattern: str) -> None:
    assert analyse(pattern).verdict == "OK"


def test_possessive_and_atomic_groups_fix_the_problem() -> None:
    assert analyse(r"(a++)+$").verdict == "OK"
    assert analyse(r"(?>a+)+$").verdict == "OK"


def test_flags_change_the_verdict() -> None:
    assert analyse(r"^(?:a+|A+)+$").verdict == "EXPONENTIAL"
    assert analyse(r"^(?:a|bA|B)+$").verdict == "OK"
    assert analyse(r"^(?:ab|A|b)+$").verdict == "OK"
    assert analyse(r"^(?:ab|A|b)+$", re.IGNORECASE).verdict == "EXPONENTIAL"


def test_function_matters() -> None:
    assert analyse(r"(a+)+", function="search").verdict == "OK"
    assert analyse(r"(a+)+", function="fullmatch").verdict == "EXPONENTIAL"


def test_path_counts_are_exact() -> None:
    assert automaton.Automaton(r"(a+)+$").count_paths("a" * 11) == 2**10
    assert automaton.Automaton(r"a+b").count_paths("aaab") == 1


def test_budget_gives_unknown(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(automaton, "BUDGET", 1)
    assert analyse(r"(\w+\s?)+$").verdict == "UNKNOWN"


def test_extract_resolves_imports_flags_and_skips_dynamic_patterns() -> None:
    source = (
        "import re as rx\nfrom re import search as s\nimport json\n"
        "rx.compile('a', rx.I | rx.X)\ns('b', t)\nrx.sub('c', '', t, flags=rx.M)\n"
        "rx.match(dynamic, t)\njson.compile('d')\n"
    )
    assert list(extract(source)) == [
        (4, "a", int(re.I | re.X), "compile"), (5, "b", 0, "search"), (6, "c", int(re.M), "sub"),
    ]


def test_example_file_and_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(EXAMPLE), "--json"]) == 2
    verdicts = [r["verdict"] for r in json.loads(capsys.readouterr().out)]
    assert verdicts == ["EXPONENTIAL", "OK", "OK", "EXPONENTIAL", "POLYNOMIAL", "OK"]
    assert main(["--pattern", r"^a+$"]) == 0
    assert main(["--pattern", r"^a*a*$"]) == 1
    assert main(["--pattern", "("]) == 3
    assert main([str(tmp_path / "missing.py")]) == 3
    (tmp_path / "broken.py").write_text("def (")
    assert main([str(tmp_path)]) == 1


def _times_out(pattern: str, text: str) -> bool:
    code = "import re, sys; re.match(sys.argv[1], sys.argv[2])"
    try:
        subprocess.run([sys.executable, "-c", code, pattern, text], timeout=3, check=True)
    except subprocess.TimeoutExpired:
        return True
    return False


def test_witness_stalls_the_real_engine() -> None:
    bad = analyse(r"^(\w+\s?)+$")
    attack = bad.prefix + bad.pump * 45 + bad.suffix
    assert _times_out(bad.pattern, attack)
    assert not _times_out(r"^(\w++\s?)+$", attack)
