"""Tests for the Archive Safety Inspector. Archives are built at runtime in tmp_path."""
from __future__ import annotations

import io
import stat
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import archive_inspector as ai  # noqa: E402


def rules(report: ai.Report) -> set[str]:
    return {f.rule for f in report.findings}


def make_zip(path: Path, files: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return path


def add_tar(tf: tarfile.TarFile, name: str, **attrs: object) -> None:
    info = tarfile.TarInfo(name)
    data = attrs.pop("data", b"")
    for key, value in attrs.items():
        setattr(info, key, value)
    info.size = len(data) if info.type == tarfile.REGTYPE else 0
    tf.addfile(info, io.BytesIO(data) if data else None)


def test_clean_zip_is_safe(tmp_path: Path) -> None:
    z = make_zip(tmp_path / "ok.zip", {"a/b.txt": b"hi", "a/c.txt": b"there"})
    report = ai.inspect(z)
    assert report.findings == []
    assert report.score == 0 and report.verdict == "SAFE"


@pytest.mark.parametrize("name", ["../evil.txt", "a/../../evil.txt", "..\\..\\evil.txt"])
def test_path_traversal(name: str) -> None:
    report = ai.check_entries([ai.Entry(name, 1, 1)])
    assert "PATH_TRAVERSAL" in rules(report)


def test_inner_dotdot_that_stays_inside_is_fine() -> None:
    assert not ai.check_entries([ai.Entry("a/b/../c.txt", 1, 1)]).findings


@pytest.mark.parametrize("name", ["/etc/passwd", "C:\\Windows\\x.dll", "//server/share"])
def test_absolute_paths(name: str) -> None:
    assert "ABSOLUTE_PATH" in rules(ai.check_entries([ai.Entry(name, 1, 1)]))


def test_bomb_ratio(tmp_path: Path) -> None:
    z = make_zip(tmp_path / "bomb.zip", {"zeros.bin": b"\0" * (5 << 20)})
    report = ai.inspect(z)
    assert "BOMB_RATIO" in rules(report)
    assert report.verdict == "REVIEW"   # high = 30 < 40


def test_small_compressible_file_is_not_a_bomb(tmp_path: Path) -> None:
    z = make_zip(tmp_path / "small.zip", {"zeros.bin": b"\0" * 100_000})
    assert ai.inspect(z).findings == []


def test_duplicate_case_collision() -> None:
    report = ai.check_entries([ai.Entry("App/x.yml", 1, 1), ai.Entry("app/X.yml", 1, 1)])
    assert rules(report) == {"DUPLICATE_ENTRY"}


def test_zip_symlink_escape(tmp_path: Path) -> None:
    path = tmp_path / "link.zip"
    with zipfile.ZipFile(path, "w") as zf:
        info = zipfile.ZipInfo("app/keys")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, "../../.ssh")
        inner = zipfile.ZipInfo("app/ok")
        inner.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(inner, "../app/README")
    report = ai.inspect(path)
    assert [f.entry for f in report.findings] == ["app/keys"]
    assert report.findings[0].rule == "LINK_ESCAPE"


def test_tar_links_setuid_and_special(tmp_path: Path) -> None:
    path = tmp_path / "t.tar.gz"
    with tarfile.open(path, "w:gz") as tf:
        add_tar(tf, "bin/tool", data=b"x", mode=0o4755)
        add_tar(tf, "etc", type=tarfile.SYMTYPE, linkname="/etc")
        add_tar(tf, "hard", type=tarfile.LNKTYPE, linkname="../outside")
        add_tar(tf, "fifo", type=tarfile.FIFOTYPE)
        add_tar(tf, "docs/latest", type=tarfile.SYMTYPE, linkname="v1/index.html")
    report = ai.inspect(path)
    found = {(f.rule, f.entry) for f in report.findings}
    assert found == {("SETUID_BIT", "bin/tool"), ("LINK_ESCAPE", "etc"),
                     ("LINK_ESCAPE", "hard"), ("SPECIAL_FILE", "fifo")}
    assert report.verdict == "DANGEROUS"


def test_total_size_and_entry_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ai, "TOTAL_SIZE_LIMIT", 10)
    monkeypatch.setattr(ai, "ENTRY_LIMIT", 2)
    entries = [ai.Entry(f"f{i}", 5, 5) for i in range(3)]
    assert rules(ai.check_entries(entries)) == {"TOTAL_SIZE", "TOO_MANY_ENTRIES"}


def test_score_is_capped() -> None:
    entries = [ai.Entry(f"../x{i}", 1, 1) for i in range(5)]
    assert ai.check_entries(entries).score == 100


def test_demo_cli_and_exit_codes(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    assert ai.main(["--demo"]) == 1
    out = capsys.readouterr().out
    for rule in ("PATH_TRAVERSAL", "ABSOLUTE_PATH", "BOMB_RATIO", "DUPLICATE_ENTRY", "LINK_ESCAPE"):
        assert rule in out
    assert "Risk: 100/100  verdict: DANGEROUS" in out
    ok = make_zip(tmp_path / "ok.zip", {"a.txt": b"a"})
    assert ai.main([str(ok), "--json"]) == 0
    assert '"verdict": "SAFE"' in capsys.readouterr().out
    assert ai.main([str(tmp_path / "missing.zip")]) == 2
    (tmp_path / "plain.txt").write_text("not an archive")
    assert ai.main([str(tmp_path / "plain.txt")]) == 2
