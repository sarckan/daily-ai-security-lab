"""Offline Vulnerability Matcher.

Checks the pinned packages of a requirements file against a local database of
OSV-format advisories, without any network access. Versions are compared the
way pip compares them (a PEP 440 implementation in the standard library), and
OSV ``ECOSYSTEM`` ranges (``introduced`` / ``fixed`` / ``last_affected``
events) plus explicit ``versions`` lists are evaluated exactly as the OSV
schema describes. Every hit names the advisory, its severity and the smallest
version that fixes it.

Usage::

    python vuln_matcher.py check examples/requirements.txt examples/advisories.json
    python vuln_matcher.py compare 2.0.0rc1 2.0.0

Exit codes for ``check``: 0 no known vulnerabilities, 1 vulnerable at or above
``--fail-on``, 2 unreadable input.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

# --------------------------------------------------------------------------- #
# PEP 440 versions
# --------------------------------------------------------------------------- #

_VERSION_RE = re.compile(
    r"""^\s*v?
    (?:(?P<epoch>\d+)!)?
    (?P<release>\d+(?:\.\d+)*)
    (?:[-_.]?(?P<pre_l>alpha|beta|preview|pre|rc|a|b|c)[-_.]?(?P<pre_n>\d+)?)?
    (?:-(?P<post_n1>\d+)|[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>\d+)?)?
    (?:[-_.]?(?P<dev_l>dev)[-_.]?(?P<dev_n>\d+)?)?
    (?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?
    \s*$""",
    re.VERBOSE | re.IGNORECASE,
)
_PRE_RANK = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "c": 2, "rc": 2, "pre": 2, "preview": 2}

VersionKey = tuple[int, tuple[int, ...], tuple[int, int], int, tuple[int, int]]


def version_key(text: str) -> VersionKey:
    """Return a sort key that orders versions exactly like PEP 440.

    ``1.0.dev1 < 1.0a1 < 1.0rc1 < 1.0 == 1.0.0 < 1.0.post1 < 1.0.1``.
    Raises ``ValueError`` for strings that are not valid versions.
    """
    m = _VERSION_RE.match(text)
    if not m:
        raise ValueError(f"invalid version: {text!r}")
    release = [int(p) for p in m["release"].split(".")]
    while len(release) > 1 and release[-1] == 0:
        release.pop()
    has_pre = m["pre_l"] is not None
    has_post = m["post_n1"] is not None or m["post_l"] is not None
    has_dev = m["dev_l"] is not None
    if has_pre:
        pre = (_PRE_RANK[m["pre_l"].lower()], int(m["pre_n"] or 0))
    elif has_dev and not has_post:
        pre = (-1, 0)  # 1.0.dev1 sorts before 1.0a1
    else:
        pre = (3, 0)  # final release sorts after every pre-release
    post = int(m["post_n1"] or m["post_n2"] or 0) if has_post else -1
    dev = (0, int(m["dev_n"] or 0)) if has_dev else (1, 0)
    return (int(m["epoch"] or 0), tuple(release), pre, post, dev)


def compare(a: str, b: str) -> int:
    """Return -1, 0 or 1 as version ``a`` is lower, equal or higher than ``b``."""
    ka, kb = version_key(a), version_key(b)
    return (ka > kb) - (ka < kb)


def normalize_name(name: str) -> str:
    """PEP 503 name normalisation: ``Py_YAML`` and ``py.yaml`` are ``py-yaml``."""
    return re.sub(r"[-_.]+", "-", name).lower()


# --------------------------------------------------------------------------- #
# Inputs
# --------------------------------------------------------------------------- #

_REQ_RE = re.compile(r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?P<spec>.*)$")


@dataclass
class Requirement:
    name: str
    version: str | None  # None when the line is not an exact pin
    line: int
    raw: str


def parse_requirements(text: str) -> list[Requirement]:
    """Parse ``name==version`` pins; anything looser is kept with ``version=None``."""
    reqs: list[Requirement] = []
    for no, raw in enumerate(text.splitlines(), start=1):
        line = raw.split(" #", 1)[0].split(";", 1)[0].strip()
        if not line or line.startswith(("#", "-")):
            continue
        m = _REQ_RE.match(line)
        if not m:
            continue
        spec = m["spec"].strip()
        pin = re.fullmatch(r"===?\s*([^\s,]+)", spec)
        version = pin.group(1) if pin and "*" not in pin.group(1) else None
        reqs.append(Requirement(normalize_name(m["name"]), version, no, line))
    return reqs


SEVERITIES = ["LOW", "MODERATE", "HIGH", "CRITICAL"]
_WEIGHT = {"LOW": 3, "MODERATE": 10, "HIGH": 20, "CRITICAL": 40}


@dataclass
class Advisory:
    id: str
    summary: str
    severity: str
    package: str
    ranges: list[list[tuple[str, str]]] = field(default_factory=list)
    versions: list[str] = field(default_factory=list)


def load_advisories(records: list[dict]) -> list[Advisory]:
    """Flatten OSV records into one ``Advisory`` per affected PyPI package."""
    out: list[Advisory] = []
    for rec in records:
        sev = str(rec.get("database_specific", {}).get("severity", "MODERATE")).upper()
        sev = sev if sev in SEVERITIES else "MODERATE"
        for aff in rec.get("affected", []):
            pkg = aff.get("package", {})
            if pkg.get("ecosystem", "PyPI") != "PyPI":
                continue
            ranges = [
                [(k, str(v)) for ev in r.get("events", []) for k, v in ev.items()]
                for r in aff.get("ranges", [])
                if r.get("type") == "ECOSYSTEM"
            ]
            out.append(Advisory(rec["id"], rec.get("summary", ""), sev,
                                normalize_name(pkg["name"]), ranges,
                                [str(v) for v in aff.get("versions", [])]))
    return out


# --------------------------------------------------------------------------- #
# Matching
# --------------------------------------------------------------------------- #


def in_range(version: str, events: list[tuple[str, str]]) -> tuple[bool, str | None]:
    """Evaluate one OSV ECOSYSTEM range; return (affected, fixed_version).

    Events are sorted by version ("0" sorts first) and walked in order:
    ``introduced`` opens an affected interval, ``fixed`` closes it (exclusive)
    and ``last_affected`` closes it (inclusive).
    """
    def key(ev: tuple[str, str]) -> VersionKey:
        return version_key("0") if ev[1] == "0" else version_key(ev[1])

    v = version_key(version)
    affected, fixed_by = False, None
    for kind, ver in sorted(events, key=key):
        k = key((kind, ver))
        if kind == "introduced" and v >= k:
            affected, fixed_by = True, None
        elif kind == "fixed" and v >= k:
            affected = False
        elif kind == "fixed" and affected and fixed_by is None:
            fixed_by = ver
        elif kind == "last_affected" and v > k:
            affected = False
    return affected, fixed_by if affected else None


@dataclass
class Finding:
    package: str
    version: str
    line: int
    advisory: str
    severity: str
    summary: str
    fixed_in: str | None


def match(reqs: list[Requirement], advisories: list[Advisory]) -> tuple[list[Finding], list[Requirement]]:
    """Return (findings, unpinned requirements that could not be checked)."""
    by_pkg: dict[str, list[Advisory]] = {}
    for adv in advisories:
        by_pkg.setdefault(adv.package, []).append(adv)
    findings: list[Finding] = []
    unpinned = [r for r in reqs if r.version is None]
    for req in reqs:
        if req.version is None:
            continue
        for adv in by_pkg.get(req.name, []):
            hit, fix = False, None
            if any(compare(req.version, v) == 0 for v in adv.versions):
                hit = True
            for events in adv.ranges:
                r_hit, r_fix = in_range(req.version, events)
                if r_hit:
                    hit = True
                    if r_fix and (fix is None or compare(r_fix, fix) > 0):
                        fix = r_fix
            if hit:
                findings.append(Finding(req.name, req.version, req.line, adv.id,
                                        adv.severity, adv.summary, fix))
    findings.sort(key=lambda f: (-SEVERITIES.index(f.severity), f.package, f.advisory))
    return findings, unpinned


def risk_score(findings: list[Finding], unpinned: int) -> int:
    """0-100: severity weights per finding, +5 per unpinned (unverifiable) line."""
    return min(100, sum(_WEIGHT[f.severity] for f in findings) + 5 * unpinned)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


def _report(findings: list[Finding], unpinned: list[Requirement], checked: int) -> str:
    lines = [f"{'package':<12} {'version':<12} {'advisory':<15} {'severity':<9} fixed in"]
    for f in findings:
        lines.append(f"{f.package:<12} {f.version:<12} {f.advisory:<15} {f.severity:<9} "
                     f"{f.fixed_in or 'no fix'}")
    for r in unpinned:
        lines.append(f"{r.name:<12} {'?':<12} {'UNPINNED':<15} {'-':<9} line {r.line}: {r.raw}")
    vuln_pkgs = len({f.package for f in findings})
    score = risk_score(findings, len(unpinned))
    lines.append(f"{checked} pinned, {vuln_pkgs} vulnerable, {len(findings)} advisories, "
                 f"{len(unpinned)} unpinned -> risk {score}/100")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Match pinned requirements against OSV advisories offline.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    chk = sub.add_parser("check", help="check a requirements file against an advisory DB")
    chk.add_argument("requirements", type=Path)
    chk.add_argument("advisories", type=Path, help="JSON list of OSV records")
    chk.add_argument("--fail-on", choices=SEVERITIES, default="LOW",
                     help="lowest severity that makes the exit code 1 (default LOW)")
    chk.add_argument("--json", action="store_true", help="machine-readable output")
    cmp_ = sub.add_parser("compare", help="compare two PEP 440 versions")
    cmp_.add_argument("a")
    cmp_.add_argument("b")
    args = ap.parse_args(argv)

    if args.cmd == "compare":
        try:
            c = compare(args.a, args.b)
        except ValueError as exc:
            print(exc, file=sys.stderr)
            return 2
        print(f"{args.a} {'<=>'[c + 1]} {args.b}")
        return 0

    try:
        reqs = parse_requirements(args.requirements.read_text(encoding="utf-8"))
        data = json.loads(args.advisories.read_text(encoding="utf-8"))
        advisories = load_advisories(data if isinstance(data, list) else [data])
        findings, unpinned = match(reqs, advisories)
    except (OSError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    checked = sum(1 for r in reqs if r.version is not None)
    if args.json:
        print(json.dumps({"findings": [asdict(f) for f in findings],
                          "unpinned": [asdict(r) for r in unpinned],
                          "risk": risk_score(findings, len(unpinned))}, indent=2))
    else:
        print(_report(findings, unpinned, checked))
    threshold = SEVERITIES.index(args.fail_on)
    return 1 if any(SEVERITIES.index(f.severity) >= threshold for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
