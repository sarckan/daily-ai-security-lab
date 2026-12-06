"""Archive Safety Inspector: check .zip / .tar archives *before* you extract them.

Reads only the archive's metadata (names, sizes, modes, link targets) and never
writes a file to disk. Flags the classic extraction attacks:

* Zip Slip / path traversal (``../../etc/cron.d/x``)
* absolute paths (``/etc/passwd``, ``C:\\Windows\\...``)
* symlinks and hard links that point outside the extraction folder
* decompression bombs (extreme compression ratio or huge total size)
* duplicate / case-colliding entries that overwrite each other
* setuid/setgid bits and device or FIFO entries in tarballs

Each finding has a rule id, severity and the offending entry. The archive gets a
0-100 risk score and a verdict (SAFE / REVIEW / DANGEROUS).
"""
from __future__ import annotations

import argparse
import json
import posixpath
import stat
import sys
import tarfile
import tempfile
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path

WEIGHTS: dict[str, int] = {"critical": 40, "high": 30, "medium": 15, "low": 5}
RATIO_LIMIT = 100.0               # uncompressed / compressed per entry
RATIO_MIN_SIZE = 1 << 20          # only judge ratio for entries >= 1 MiB
TOTAL_SIZE_LIMIT = 1 << 30        # 1 GiB uncompressed in total
ENTRY_LIMIT = 10_000


@dataclass(frozen=True)
class Entry:
    """Format-independent view of one archive member."""

    name: str
    size: int
    compressed: int
    kind: str = "file"            # file | dir | symlink | hardlink | special
    mode: int = 0
    link: str = ""


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    entry: str
    detail: str


@dataclass
class Report:
    archive: str
    entries: int
    total_size: int
    findings: list[Finding] = field(default_factory=list)

    @property
    def score(self) -> int:
        return min(100, sum(WEIGHTS[f.severity] for f in self.findings))

    @property
    def verdict(self) -> str:
        if not self.findings:
            return "SAFE"
        return "DANGEROUS" if self.score >= 40 else "REVIEW"

    def to_dict(self) -> dict[str, object]:
        data = asdict(self)
        data.update(score=self.score, verdict=self.verdict)
        return data


# ---------------------------------------------------------------- readers
def read_zip(path: Path) -> list[Entry]:
    entries: list[Entry] = []
    with zipfile.ZipFile(path) as zf:
        for info in zf.infolist():
            mode = (info.external_attr >> 16) & 0xFFFF
            kind, link = "file", ""
            if info.is_dir():
                kind = "dir"
            elif stat.S_ISLNK(mode):
                kind = "symlink"
                # a zip symlink stores its target as the (tiny) file body
                link = zf.read(info)[:4096].decode("utf-8", "replace")
            entries.append(Entry(info.filename, info.file_size,
                                 info.compress_size, kind, mode, link))
    return entries


def read_tar(path: Path) -> list[Entry]:
    entries: list[Entry] = []
    with tarfile.open(path) as tf:
        for m in tf.getmembers():
            if m.issym():
                kind = "symlink"
            elif m.islnk():
                kind = "hardlink"
            elif m.isdir():
                kind = "dir"
            elif m.isfile():
                kind = "file"
            else:
                kind = "special"
            entries.append(Entry(m.name, m.size, m.size, kind, m.mode, m.linkname))
    return entries


def read_entries(path: Path) -> list[Entry]:
    if zipfile.is_zipfile(path):
        return read_zip(path)
    if tarfile.is_tarfile(path):
        return read_tar(path)
    raise ValueError(f"{path}: not a zip or tar archive")


# ---------------------------------------------------------------- checks
def is_absolute(name: str) -> bool:
    n = name.replace("\\", "/")
    return n.startswith("/") or (len(n) > 1 and n[1] == ":") or n.startswith("//")


def escapes_root(name: str) -> bool:
    """True if ``name`` normalises to a path outside the extraction root."""
    norm = posixpath.normpath(name.replace("\\", "/").lstrip("/"))
    return norm == ".." or norm.startswith("../")


def link_escapes(entry: Entry) -> bool:
    target = entry.link.replace("\\", "/")
    if is_absolute(target):
        return True
    if entry.kind == "hardlink":           # tar hard links are relative to root
        return escapes_root(target)
    base = posixpath.dirname(entry.name.replace("\\", "/"))
    return escapes_root(posixpath.join(base, target))


def check_entries(entries: list[Entry], archive: str = "<archive>") -> Report:
    report = Report(archive, len(entries), sum(e.size for e in entries))
    add = report.findings.append
    seen: dict[str, str] = {}
    for e in entries:
        if is_absolute(e.name):
            add(Finding("ABSOLUTE_PATH", "high", e.name, "path is absolute"))
        if escapes_root(e.name):
            add(Finding("PATH_TRAVERSAL", "critical", e.name,
                        "'..' climbs out of the extraction folder"))
        if e.kind in ("symlink", "hardlink") and link_escapes(e):
            add(Finding("LINK_ESCAPE", "critical", e.name,
                        f"{e.kind} -> {e.link} points outside the folder"))
        if e.kind == "special":
            add(Finding("SPECIAL_FILE", "medium", e.name, "device or FIFO entry"))
        if e.mode & (stat.S_ISUID | stat.S_ISGID) and e.kind == "file":
            add(Finding("SETUID_BIT", "high", e.name, f"mode {oct(e.mode & 0o7777)}"))
        if e.size >= RATIO_MIN_SIZE and e.compressed > 0:
            ratio = e.size / e.compressed
            if ratio > RATIO_LIMIT:
                add(Finding("BOMB_RATIO", "high", e.name,
                            f"{e.size:,} B from {e.compressed:,} B (ratio {ratio:,.0f}:1)"))
        key = posixpath.normpath(e.name.replace("\\", "/")).lower()
        if e.kind != "dir" and key in seen:
            add(Finding("DUPLICATE_ENTRY", "medium", e.name,
                        f"collides with {seen[key]!r}; one overwrites the other"))
        seen.setdefault(key, e.name)
    if report.total_size > TOTAL_SIZE_LIMIT:
        add(Finding("TOTAL_SIZE", "medium", "*",
                    f"{report.total_size:,} B uncompressed (limit {TOTAL_SIZE_LIMIT:,})"))
    if len(entries) > ENTRY_LIMIT:
        add(Finding("TOO_MANY_ENTRIES", "low", "*", f"{len(entries):,} entries"))
    return report


def inspect(path: Path) -> Report:
    return check_entries(read_entries(path), str(path))


# ---------------------------------------------------------------- demo
def build_demo_zip(dest: Path) -> Path:
    """Build a small archive with one example of most attacks (nothing is extracted)."""
    out = dest / "release.zip"
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app/README.txt", "hello\n")
        zf.writestr("app/config.yml", "debug: false\n")
        zf.writestr("../../etc/cron.d/backdoor", "* * * * * root id\n")
        zf.writestr("/usr/local/bin/update.sh", "#!/bin/sh\n")
        zf.writestr("data/zeros.bin", b"\0" * (20 << 20))
        zf.writestr("app/Config.yml", "debug: true\n")
        link = zipfile.ZipInfo("app/keys")
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(link, "../../../home/user/.ssh")
    return out


# ---------------------------------------------------------------- CLI
ICON = {"critical": "!!", "high": "XX", "medium": "~ ", "low": ". "}


def render(report: Report) -> str:
    lines = [f"Archive: {Path(report.archive).name}  "
             f"({report.entries} entries, {report.total_size:,} B uncompressed)"]
    for f in report.findings:
        lines.append(f"{ICON[f.severity]} {f.rule:<16} {f.severity:<8} {f.entry}")
        lines.append(f"      - {f.detail}")
    lines.append(f"Risk: {report.score}/100  verdict: {report.verdict}  "
                 f"({len(report.findings)} findings)")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Inspect a .zip/.tar archive before extracting it.")
    ap.add_argument("archive", nargs="?", type=Path, help="archive to inspect")
    ap.add_argument("--demo", action="store_true", help="build and inspect a demo archive")
    ap.add_argument("--json", action="store_true", help="print JSON instead of text")
    ap.add_argument("--threshold", type=int, default=40,
                    help="exit 1 when the risk score reaches this (default 40)")
    args = ap.parse_args(argv)
    with tempfile.TemporaryDirectory() as tmp:
        target = build_demo_zip(Path(tmp)) if args.demo else args.archive
        if target is None:
            ap.error("give an archive path or --demo")
        try:
            report = inspect(target)
        except (OSError, ValueError, zipfile.BadZipFile, tarfile.TarError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    print(json.dumps(report.to_dict(), indent=2) if args.json else render(report))
    return 1 if report.score >= args.threshold else 0


if __name__ == "__main__":
    sys.exit(main())
