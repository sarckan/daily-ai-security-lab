"""Tests for the model pickle scanner. Fixtures are built at runtime and never unpickled."""

from __future__ import annotations

import json
import os
import pickle
import sys
import zipfile
from collections import OrderedDict
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from pickle_scanner import Report, build_demo, classify, main, scan_bytes, scan_file  # noqa: E402


class ShellPayload:
    """Pickles to a call of os.system; only ever dumped, never loaded."""

    def __reduce__(self):
        return (os.system, ("echo pwned",))


class EvalPayload:
    def __reduce__(self):
        return (eval, ("1+1",))


def scan(data: bytes) -> Report:
    report = Report("mem")
    scan_bytes(data, report)
    return report


@pytest.mark.parametrize("proto", range(0, pickle.HIGHEST_PROTOCOL + 1))
def test_os_system_detected_every_protocol(proto: int) -> None:
    r = scan(pickle.dumps({"w": [1.0], "x": ShellPayload()}, protocol=proto))
    assert r.verdict == "DANGEROUS"
    assert any(i.endswith(".system") for i in r.imports)


@pytest.mark.parametrize("proto", range(0, pickle.HIGHEST_PROTOCOL + 1))
def test_clean_state_dict_is_safe(proto: int) -> None:
    r = scan(pickle.dumps(OrderedDict(a=[0.1, 0.2], b={"c": (1, 2)}), protocol=proto))
    assert r.verdict == "SAFE" and r.score == 0
    assert r.imports == ["collections.OrderedDict"]


def test_builtin_eval_is_critical() -> None:
    r = scan(pickle.dumps(EvalPayload(), protocol=4))
    assert r.verdict == "DANGEROUS"
    assert "builtins.eval" in r.imports


def test_memoised_global_reused_via_get() -> None:
    # The same class pickled twice: second reference comes from the memo (BINGET).
    r = scan(pickle.dumps([ShellPayload(), ShellPayload()], protocol=4))
    assert sum(f.severity == "CRITICAL" for f in r.findings) == 1
    assert r.calls == 2


def test_classify_rules() -> None:
    assert classify("subprocess", "Popen")[0] == "CRITICAL"
    assert classify("os.path", "join")[0] == "CRITICAL"
    assert classify("builtins", "getattr")[0] == "CRITICAL"
    assert classify("builtins", "set") is None
    assert classify("torch", "FloatStorage") is None
    assert classify("torch._utils", "_rebuild_tensor_v2") is None
    assert classify("mylib", "Layer")[0] == "WARNING"


def test_score_caps_at_100() -> None:
    data = pickle.dumps([ShellPayload(), EvalPayload(), ShellPayload()], protocol=0)
    assert scan(data).score == 100


def test_concatenated_pickles_all_scanned() -> None:
    data = pickle.dumps(OrderedDict(), protocol=2) + pickle.dumps(ShellPayload(), protocol=2)
    assert scan(data).verdict == "DANGEROUS"


def test_garbage_is_reported_not_crashing() -> None:
    r = scan(b"\x80\x04\x95garbage-not-a-pickle")
    assert r.verdict == "SUSPICIOUS"
    assert "unparseable" in r.findings[0].message


def test_zip_checkpoint_members_scanned(tmp_path: Path) -> None:
    pt = tmp_path / "model.pt"
    with zipfile.ZipFile(pt, "w") as zf:
        zf.writestr("model/data.pkl", pickle.dumps(ShellPayload(), protocol=2))
        zf.writestr("model/data/0", b"\x00" * 16)
    r = scan_file(pt)
    assert r.verdict == "DANGEROUS"
    assert r.findings[0].member == "model/data.pkl"


def test_demo_fixtures(tmp_path: Path) -> None:
    clean, evil, plugin = build_demo(tmp_path)
    assert scan_file(clean).verdict == "SAFE"
    assert scan_file(evil).verdict == "DANGEROUS"
    assert scan_file(evil).imports == ["os.system"]
    assert scan_file(plugin).verdict == "SUSPICIOUS"
    assert scan_file(plugin).score == 15


def test_cli_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    clean, evil, plugin = build_demo(tmp_path)
    assert main([str(clean)]) == 0
    assert main([str(plugin)]) == 0
    assert main([str(plugin), "--strict"]) == 1
    assert main([str(tmp_path)]) == 1
    assert main([str(tmp_path / "missing.pkl")]) == 2
    out = capsys.readouterr().out
    assert "3 files: 1 SAFE, 1 SUSPICIOUS, 1 DANGEROUS" in out


def test_cli_json(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _, evil, _ = build_demo(tmp_path)
    main([str(evil), "--json"])
    data = json.loads(capsys.readouterr().out)
    assert data[0]["verdict"] == "DANGEROUS" and data[0]["score"] == 70


def test_demo_flag(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--demo"]) == 1
    assert "models/backdoored_model.pkl  DANGEROUS" in capsys.readouterr().out


def test_scanner_never_unpickles(monkeypatch: pytest.MonkeyPatch) -> None:
    data = pickle.dumps(ShellPayload(), protocol=4)

    def boom(*_a: object, **_k: object) -> None:
        raise AssertionError("pickle.load must never be called")

    monkeypatch.setattr(pickle, "loads", boom)
    monkeypatch.setattr(pickle, "load", boom)
    monkeypatch.setattr(pickle, "Unpickler", boom)
    assert scan(data).verdict == "DANGEROUS"
