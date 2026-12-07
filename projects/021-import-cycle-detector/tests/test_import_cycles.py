"""Tests for the Import Cycle Detector. Packages are written to tmp_path at runtime."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import import_cycles as ic  # noqa: E402

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "shop"


def make_pkg(root: Path, files: dict[str, str], name: str = "pkg") -> Path:
    pkg = root / name
    for rel, body in {"__init__.py": "", **files}.items():
        path = pkg / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body)
    return pkg


def chains(report: ic.Report, kind: str) -> list[list[str]]:
    return [[e.src for e in c.path] for c in report.cycles if c.kind == kind]


def test_example_has_one_hard_and_one_deferred_cycle():
    r = ic.analyse(EXAMPLE)
    assert len(r.modules) == 10
    assert len(r.hard) == 1 and len(r.deferred) == 1
    hard = r.hard[0]
    assert hard.members == ["shop.discounts", "shop.models", "shop.pricing"]
    assert [(e.file, e.line) for e in hard.path] == [
        ("discounts.py", 2), ("models.py", 4), ("pricing.py", 2)]
    deferred = r.deferred[0]
    assert deferred.members == ["shop.notify", "shop.orders"]
    assert any(e.deferred == "function" for e in deferred.path)


def test_relative_and_absolute_imports_resolve(tmp_path):
    pkg = make_pkg(tmp_path, {
        "a.py": "import pkg.b\n",
        "b.py": "from .sub import c\n",
        "sub/__init__.py": "",
        "sub/c.py": "from ..a import thing\nfrom .. import b\n",
    })
    r = ic.analyse(pkg)
    pairs = {(e.src, e.dst) for e in r.edges}
    assert pairs == {("pkg.a", "pkg.b"), ("pkg.b", "pkg.sub.c"),
                     ("pkg.sub.c", "pkg.a"), ("pkg.sub.c", "pkg.b")}
    # shortest cycle is b -> sub.c -> b, not the 3-module loop
    assert chains(r, "hard") == [["pkg.b", "pkg.sub.c"]]
    assert r.hard[0].members == ["pkg.a", "pkg.b", "pkg.sub.c"]


def test_from_package_import_submodule_targets_submodule(tmp_path):
    pkg = make_pkg(tmp_path, {"x.py": "from . import y\n", "y.py": "VALUE = 1\n"})
    r = ic.analyse(pkg)
    assert [(e.src, e.dst) for e in r.edges] == [("pkg.x", "pkg.y")]


def test_name_from_init_targets_package(tmp_path):
    pkg = make_pkg(tmp_path, {"__init__.py": "from .core import run\nVERSION = '1'\n",
                              "core.py": "from . import VERSION\n"})
    r = ic.analyse(pkg)
    assert chains(r, "hard") == [["pkg", "pkg.core"]]


def test_external_imports_ignored(tmp_path):
    pkg = make_pkg(tmp_path, {"a.py": "import os, json\nfrom collections import deque\n"})
    assert ic.analyse(pkg).edges == []


@pytest.mark.parametrize("body, kind", [
    ("def f():\n    from . import a\n", "function"),
    ("class K:\n    def m(self):\n        import pkg.a\n", "function"),
    ("from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    from .a import A\n", "TYPE_CHECKING"),
    ("import typing\nif typing.TYPE_CHECKING:\n    from .a import A\n", "TYPE_CHECKING"),
])
def test_deferred_cycles_are_not_hard(tmp_path, body, kind):
    pkg = make_pkg(tmp_path, {"a.py": "from . import b\n", "b.py": body})
    r = ic.analyse(pkg)
    assert r.hard == []
    assert len(r.deferred) == 1
    assert {e.deferred for e in r.deferred[0].path} == {"", kind}


@pytest.mark.parametrize("body", [
    "try:\n    from . import a\nexcept ImportError:\n    a = None\n",
    "class K:\n    from . import a\n",
    "if True:\n    from . import a\n",
    "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    pass\nelse:\n    from . import a\n",
])
def test_module_level_blocks_still_count_as_hard(tmp_path, body):
    pkg = make_pkg(tmp_path, {"a.py": "from . import b\n", "b.py": body})
    assert len(ic.analyse(pkg).hard) == 1


def test_top_level_edge_wins_over_deferred_duplicate(tmp_path):
    pkg = make_pkg(tmp_path, {
        "a.py": "from . import b\n",
        "b.py": "def f():\n    from . import a\nfrom . import a\n",
    })
    r = ic.analyse(pkg)
    assert len(r.hard) == 1 and r.deferred == []
    assert {(e.file, e.line) for e in r.hard[0].path} == {("a.py", 1), ("b.py", 3)}


def test_hard_and_deferred_in_same_component(tmp_path):
    pkg = make_pkg(tmp_path, {
        "a.py": "from . import b\n",
        "b.py": "from . import a\n",
        "c.py": "from . import a\n",
        "d.py": "",
    })
    (pkg / "a.py").write_text("from . import b\ndef f():\n    from . import c\n")
    r = ic.analyse(pkg)
    assert chains(r, "hard") == [["pkg.a", "pkg.b"]]
    assert chains(r, "deferred") == [["pkg.a", "pkg.c"]]


def test_tarjan_components():
    adj = {"a": ["b"], "b": ["c"], "c": ["a", "d"], "d": ["e"], "e": ["d"], "f": ["a"]}
    assert ic.tarjan(list("abcdef"), adj) == [["a", "b", "c"], ["d", "e"]]


def test_syntax_error_is_reported_not_fatal(tmp_path):
    pkg = make_pkg(tmp_path, {"bad.py": "def (:\n", "ok.py": "from . import bad\n"})
    r = ic.analyse(pkg)
    assert r.errors == ["bad.py: SyntaxError"]
    assert [(e.src, e.dst) for e in r.edges] == [("pkg.ok", "pkg.bad")]


def test_relative_import_above_root_ignored(tmp_path):
    pkg = make_pkg(tmp_path, {"a.py": "from .... import nothing\n"})
    assert ic.analyse(pkg).edges == []


def test_cli_exit_codes_and_json(tmp_path, capsys):
    assert ic.main([str(EXAMPLE)]) == 1
    out = capsys.readouterr().out
    assert "HARD CYCLE 1 (3 modules)" in out and "Verdict: FAIL" in out
    clean = make_pkg(tmp_path, {"a.py": "from . import b\n", "b.py": ""})
    assert ic.main([str(clean), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["cycles"] == [] and data["stats"]["edges"] == 1
    assert ic.main([str(tmp_path / "missing")]) == 2


def test_dot_output_marks_cycle_edges(capsys):
    ic.main([str(EXAMPLE), "--dot"])
    dot = capsys.readouterr().out
    assert dot.startswith('digraph "shop"')
    assert '"shop.models" -> "shop.pricing" [color="red", penwidth=2];' in dot
    assert '"shop.notify" -> "shop.orders" [style=dashed];' in dot
