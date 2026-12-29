"""SBOM Drift Detector: diff two CycloneDX JSON SBOMs and flag risky supply-chain changes.

Compares the software bill of materials of a previous release ("before") with a new
build ("after") and reports what changed between them, ranked by risk:

    SAME_VERSION_NEW_HASH  critical  same name and version, different artifact hash
    INDEX_CHANGED          high      package now comes from another index / repository
    DOWNGRADE              high      version went backwards
    COPYLEFT_LICENSE       high      license changed to a strong copyleft one (GPL/AGPL/SSPL)
    LICENSE_CHANGED        medium    any other license change
    NEW_COMPONENT          medium    dependency that was not there before
    MAJOR_BUMP             low       major version upgrade
    MISSING_HASH           low       new or changed component without a hash
    REMOVED_COMPONENT      info      dependency no longer present
    UPGRADE                info      minor / patch upgrade

Usage:
    python sbom_drift.py before.json after.json [--json] [--fail-on high]

Exit codes: 0 no finding at/above --fail-on, 1 drift at/above --fail-on, 2 input error.
Standard library only.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from urllib.parse import parse_qs

SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]
WEIGHTS = {"critical": 40, "high": 20, "medium": 10, "low": 3, "info": 0}
COPYLEFT = re.compile(r"\b(A?GPL|SSPL|OSL|EUPL)", re.IGNORECASE)
STRONG_HASHES = ("SHA-256", "SHA-384", "SHA-512", "SHA3-256", "SHA3-512", "BLAKE2b-256")


@dataclass(frozen=True)
class Component:
    """One package from an SBOM, reduced to the fields the diff needs."""

    key: str
    name: str
    version: str
    licenses: tuple[str, ...] = ()
    hashes: dict[str, str] = field(default_factory=dict, compare=False, hash=False)
    index: str = ""


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    component: str
    detail: str


def parse_purl(purl: str) -> tuple[str, str, str]:
    """Return (type/namespace/name key, version, repository_url) from a package URL."""
    body = purl.removeprefix("pkg:")
    qualifiers = ""
    if "?" in body:
        body, qualifiers = body.split("?", 1)
    body = body.split("#", 1)[0]
    version = ""
    if "@" in body:
        body, version = body.rsplit("@", 1)
    repo = parse_qs(qualifiers).get("repository_url", [""])[0]
    return normalise_name(body), version, repo


def normalise_name(name: str) -> str:
    """PEP 503-style normalisation so `Foo_Bar` and `foo-bar` compare equal."""
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def _licenses(raw: list[dict]) -> tuple[str, ...]:
    out: list[str] = []
    for entry in raw or []:
        if "expression" in entry:
            out.append(entry["expression"])
            continue
        lic = entry.get("license", {})
        out.append(lic.get("id") or lic.get("name") or "")
    return tuple(sorted(x for x in out if x))


def load_sbom(path: Path) -> dict[str, Component]:
    """Load a CycloneDX JSON SBOM into {key: Component}. Raises ValueError on bad input."""
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"{path}: cannot read SBOM ({exc})") from exc
    if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX":
        raise ValueError(f"{path}: not a CycloneDX JSON document")
    comps: dict[str, Component] = {}
    for raw in doc.get("components", []):
        name = raw.get("name", "")
        version = raw.get("version", "")
        index = ""
        if raw.get("purl"):
            key, purl_version, index = parse_purl(raw["purl"])
            version = version or purl_version
        else:
            key = normalise_name(f"{raw.get('group', '')}/{name}".lstrip("/"))
        hashes = {h.get("alg", ""): h.get("content", "").lower() for h in raw.get("hashes", [])}
        comps[key] = Component(key, name, version, _licenses(raw.get("licenses", [])), hashes, index)
    return comps


def version_tuple(version: str) -> tuple[tuple[int, str], ...]:
    """Loose version key: numeric parts compare as numbers, pre-releases sort first."""
    parts = re.split(r"[.\-+_]", version.lstrip("vV"))
    key: list[tuple[int, str]] = []
    for part in parts:
        m = re.match(r"^(\d+)(.*)$", part)
        if m:
            key.append((int(m.group(1)), m.group(2)))
        elif part:
            key.append((-1, part))  # alpha / rc / dev parts sort below numbers
    return tuple(key)


def major(version: str) -> int:
    vt = version_tuple(version)
    return vt[0][0] if vt else 0


def shared_hash_differs(a: Component, b: Component) -> str | None:
    """Return the algorithm whose digest differs between a and b, if any."""
    for alg in sorted(set(a.hashes) & set(b.hashes)):
        if a.hashes[alg] and b.hashes[alg] and a.hashes[alg] != b.hashes[alg]:
            return alg
    return None


def has_strong_hash(c: Component) -> bool:
    return any(alg in STRONG_HASHES and val for alg, val in c.hashes.items())


def diff_sboms(before: dict[str, Component], after: dict[str, Component]) -> list[Finding]:
    """Compare two SBOMs and return findings, most severe first."""
    out: list[Finding] = []
    for key in sorted(set(before) - set(after)):
        b = before[key]
        out.append(Finding("REMOVED_COMPONENT", "info", f"{b.name} {b.version}", "no longer in the SBOM"))
    for key in sorted(after):
        a = after[key]
        label = f"{a.name} {a.version}"
        if key not in before:
            out.append(Finding("NEW_COMPONENT", "medium", label, "new dependency, review before release"))
            if not has_strong_hash(a):
                out.append(Finding("MISSING_HASH", "low", label, "no SHA-256 or stronger hash recorded"))
            if any(COPYLEFT.search(x) for x in a.licenses):
                out.append(Finding("COPYLEFT_LICENSE", "high", label, f"license {', '.join(a.licenses)}"))
            continue
        b = before[key]
        changed = False
        if a.version == b.version:
            alg = shared_hash_differs(b, a)
            if alg:
                changed = True
                out.append(Finding("SAME_VERSION_NEW_HASH", "critical", label,
                                   f"{alg} {b.hashes[alg][:12]}... -> {a.hashes[alg][:12]}... "
                                   "(artifact re-published or tampered)"))
        else:
            changed = True
            if version_tuple(a.version) < version_tuple(b.version):
                out.append(Finding("DOWNGRADE", "high", a.name, f"{b.version} -> {a.version}"))
            elif major(a.version) > major(b.version):
                out.append(Finding("MAJOR_BUMP", "low", a.name, f"{b.version} -> {a.version}"))
            else:
                out.append(Finding("UPGRADE", "info", a.name, f"{b.version} -> {a.version}"))
        if a.index != b.index:
            changed = True
            out.append(Finding("INDEX_CHANGED", "high", label,
                               f"source {b.index or 'default index'} -> {a.index or 'default index'}"))
        if a.licenses != b.licenses:
            changed = True
            new = ", ".join(a.licenses) or "none"
            old = ", ".join(b.licenses) or "none"
            copyleft = any(COPYLEFT.search(x) for x in a.licenses) and not any(
                COPYLEFT.search(x) for x in b.licenses)
            out.append(Finding("COPYLEFT_LICENSE" if copyleft else "LICENSE_CHANGED",
                               "high" if copyleft else "medium", label, f"license {old} -> {new}"))
        if changed and not has_strong_hash(a):
            out.append(Finding("MISSING_HASH", "low", label, "no SHA-256 or stronger hash recorded"))
    out.sort(key=lambda f: (-SEVERITY_ORDER.index(f.severity), f.rule, f.component))
    return out


def risk_score(findings: list[Finding]) -> int:
    return min(100, sum(WEIGHTS[f.severity] for f in findings))


def verdict(score: int) -> str:
    if score == 0:
        return "NO RISKY DRIFT"
    return "REVIEW" if score < 40 else "BLOCK RELEASE"


def render(findings: list[Finding], before: dict, after: dict) -> str:
    lines = [f"before: {len(before)} components, after: {len(after)} components"]
    for f in findings:
        lines.append(f"  {f.severity.upper():<8} {f.rule:<21} {f.component}: {f.detail}")
    counts = {s: sum(f.severity == s for f in findings) for s in reversed(SEVERITY_ORDER)}
    summary = ", ".join(f"{n} {s}" for s, n in counts.items() if n)
    score = risk_score(findings)
    lines.append(f"-> risk {score}/100 {verdict(score)} ({summary or 'no changes'})")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Diff two CycloneDX JSON SBOMs for risky drift.")
    ap.add_argument("before", type=Path)
    ap.add_argument("after", type=Path)
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--fail-on", choices=SEVERITY_ORDER, default="high",
                    help="exit 1 if any finding is at least this severe (default: high)")
    args = ap.parse_args(argv)
    try:
        before, after = load_sbom(args.before), load_sbom(args.after)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    findings = diff_sboms(before, after)
    if args.json:
        score = risk_score(findings)
        print(json.dumps({"score": score, "verdict": verdict(score),
                          "findings": [asdict(f) for f in findings]}, indent=2))
    else:
        print(render(findings, before, after))
    threshold = SEVERITY_ORDER.index(args.fail_on)
    return 1 if any(SEVERITY_ORDER.index(f.severity) >= threshold for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
