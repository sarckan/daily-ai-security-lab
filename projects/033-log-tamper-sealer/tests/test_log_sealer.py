"""Tests for the tamper-evident log sealer."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from log_sealer import epoch_key, main, seal, verify  # noqa: E402

KEY = b"test-key"
LINES = [f"Dec 28 09:{i:02d}:00 host app[42]: event number {i}" for i in range(20)]


def kinds(report) -> list[str]:
    return [f.kind for f in report.findings]


def test_intact_log_verifies():
    doc = seal(LINES, KEY)
    report = verify(LINES, doc, KEY)
    assert report.verdict == "INTACT"
    assert report.findings == []
    assert report.exit_code == 0


def test_modified_line_is_pinpointed():
    doc = seal(LINES, KEY)
    changed = list(LINES)
    changed[7] = changed[7].replace("event", "EVENT")
    report = verify(changed, doc, KEY)
    assert report.verdict == "TAMPERED"
    assert kinds(report) == ["MODIFIED"]
    assert report.findings[0].sealed_line == 8
    assert report.exit_code == 1


def test_deleted_and_inserted_lines():
    doc = seal(LINES, KEY)
    changed = LINES[:3] + LINES[4:10] + ["forged line"] + LINES[10:]
    report = verify(changed, doc, KEY)
    assert sorted(kinds(report)) == ["DELETED", "INSERTED"]
    deleted = next(f for f in report.findings if f.kind == "DELETED")
    inserted = next(f for f in report.findings if f.kind == "INSERTED")
    assert deleted.sealed_line == 4
    assert inserted.text == "forged line"


def test_moved_line_detected():
    doc = seal(LINES, KEY)
    changed = list(LINES)
    line = changed.pop(2)
    changed.insert(15, line)
    report = verify(changed, doc, KEY)
    assert kinds(report) == ["MOVED"]
    assert report.findings[0].sealed_line == 3


def test_truncation_is_tampering_but_append_is_not():
    doc = seal(LINES, KEY)
    truncated = verify(LINES[:-3], doc, KEY)
    assert kinds(truncated) == ["TRUNCATED"] * 3
    assert truncated.verdict == "TAMPERED"
    appended = verify(LINES + ["new line after sealing"], doc, KEY)
    assert kinds(appended) == ["APPENDED"]
    assert appended.verdict == "INTACT"


def test_wrong_key_invalidates_seal():
    doc = seal(LINES, KEY)
    report = verify(LINES, doc, b"other-key")
    assert report.verdict == "SEAL INVALID"
    assert report.exit_code == 2


def test_forged_seal_entry_detected():
    """Editing a log line AND its digest in the seal breaks the MAC chain."""
    doc = seal(LINES, KEY)
    forged_lines = list(LINES)
    forged_lines[5] = "innocent looking line"
    forged = seal(forged_lines, b"attacker-guess")
    doc["entries"][5]["d"] = forged["entries"][5]["d"]
    report = verify(forged_lines, doc, KEY)
    assert report.verdict == "SEAL INVALID"
    assert "entry 6" in report.seal_error


def test_dropping_seal_tail_detected_by_head():
    doc = seal(LINES, KEY)
    doc["entries"] = doc["entries"][:-2]
    doc["lines"] = len(doc["entries"])
    report = verify(LINES[:-2], doc, KEY)
    assert report.verdict == "SEAL INVALID"
    assert "head" in report.seal_error


def test_key_ratchets_per_epoch():
    k0, k1 = epoch_key(KEY, 0), epoch_key(KEY, 1)
    assert k0 != k1
    small = seal(LINES, KEY, ratchet_every=5)
    big = seal(LINES, KEY, ratchet_every=100)
    assert small["entries"][4]["m"] == big["entries"][4]["m"]  # same first epoch
    assert small["entries"][5]["m"] != big["entries"][5]["m"]  # new epoch key
    assert verify(LINES, small, KEY).verdict == "INTACT"


def test_cli_seal_and_verify(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    log = tmp_path / "app.log"
    log.write_text("\n".join(LINES) + "\n", encoding="utf-8")
    assert main(["seal", str(log), "--key", "k"]) == 0
    assert json.loads((tmp_path / "app.log.seal").read_text())["lines"] == len(LINES)
    assert main(["verify", str(log), "--key", "k"]) == 0
    log.write_text("\n".join(LINES[1:]) + "\n", encoding="utf-8")
    assert main(["verify", str(log), "--key", "k", "--json"]) == 1
    out = capsys.readouterr().out
    assert '"verdict": "TAMPERED"' in out
    assert main(["verify", str(tmp_path / "missing.log"), "--key", "k"]) == 3
