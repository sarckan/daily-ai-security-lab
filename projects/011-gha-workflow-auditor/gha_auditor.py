"""GitHub Actions Workflow Auditor.

Offline static checks for `.github/workflows/*.yml` files. Flags the
patterns behind most real-world CI supply-chain incidents: unpinned
third-party actions, script injection from attacker-controlled event
fields, "pwn request" checkouts under ``pull_request_target``, broad
token permissions, secrets echoed to logs, curl-pipe-shell installers
and self-hosted runners exposed to pull requests.

Usage:
    python gha_auditor.py examples/risky.yml
    python gha_auditor.py --json --fail-on medium .github/workflows/
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import yaml

SEVERITY_WEIGHT: dict[str, int] = {"critical": 40, "high": 25, "medium": 10, "low": 3}
SEVERITY_ORDER: list[str] = ["low", "medium", "high", "critical"]

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
EXPR_RE = re.compile(r"\$\{\{\s*([^}]*?)\s*\}\}")
# Event fields an outside contributor can set to arbitrary text.
UNTRUSTED_RE = re.compile(
    r"github\.(head_ref"
    r"|event\.(issue|pull_request|comment|review|review_comment|discussion|head_commit|commits|pages)"
    r"[\w.\[\]*]*\.(title|body|message|name|label|ref|email|page_name|default_branch))"
)
SECRET_ECHO_RE = re.compile(r"\b(echo|printf|cat)\b[^\n]*\$\{\{\s*secrets\.", re.I)
CURL_PIPE_RE = re.compile(r"\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z)?sh\b")
PR_HEAD_RE = re.compile(r"github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref")
BRANCH_REFS = {"main", "master", "develop", "dev", "trunk", "latest"}


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    line: int
    job: str
    message: str


@dataclass
class Report:
    path: str
    findings: list[Finding]

    @property
    def risk(self) -> int:
        return min(100, sum(SEVERITY_WEIGHT[f.severity] for f in self.findings))

    def worst(self) -> str | None:
        ranks = [SEVERITY_ORDER.index(f.severity) for f in self.findings]
        return SEVERITY_ORDER[max(ranks)] if ranks else None


def _line_of(lines: list[str], needle: str, start: int = 0) -> int:
    """1-based line of the first line (from `start`) containing `needle`."""
    for i in range(start, len(lines)):
        if needle in lines[i]:
            return i + 1
    for i, text in enumerate(lines):
        if needle in text:
            return i + 1
    return 0


def _triggers(doc: dict[Any, Any]) -> set[str]:
    # PyYAML (YAML 1.1) parses the bare key `on` as boolean True.
    raw = doc.get("on", doc.get(True))
    if isinstance(raw, str):
        return {raw}
    if isinstance(raw, list):
        return {str(x) for x in raw}
    if isinstance(raw, dict):
        return {str(k) for k in raw}
    return set()


def _check_uses(uses: str, job: str, lines: list[str], out: list[Finding]) -> None:
    if uses.startswith("./"):
        return
    line = _line_of(lines, uses)
    if uses.startswith("docker://"):
        if "@sha256:" not in uses:
            out.append(Finding("GHA001", "medium", line, job,
                               f"docker image '{uses}' is not pinned to a digest"))
        return
    if "@" not in uses:
        out.append(Finding("GHA001", "high", line, job, f"action '{uses}' has no version at all"))
        return
    name, ref = uses.rsplit("@", 1)
    if SHA_RE.match(ref):
        return
    if name.startswith(("actions/", "github/")):
        sev = "low"  # first-party: tag is lower risk, still mutable
    elif ref in BRANCH_REFS:
        sev = "high"
    else:
        sev = "medium"
    out.append(Finding("GHA001", sev, line, job,
                       f"{uses} is a mutable ref; pin a commit SHA"))


def _check_run(run: str, job: str, lines: list[str], out: list[Finding]) -> None:
    for expr in EXPR_RE.findall(run):
        if UNTRUSTED_RE.search(expr):
            out.append(Finding("GHA002", "high", _line_of(lines, expr), job,
                               f"untrusted {expr} in run: (script injection)"))
    for raw in run.splitlines():
        if SECRET_ECHO_RE.search(raw):
            out.append(Finding("GHA005", "high", _line_of(lines, raw.strip()), job,
                               "secret echoed into the job log"))
        if CURL_PIPE_RE.search(raw):
            out.append(Finding("GHA006", "medium", _line_of(lines, raw.strip()), job,
                               "curl | bash runs an unverified remote script"))


def audit_text(text: str, path: str = "<workflow>") -> Report:
    """Audit one workflow given as YAML text."""
    doc = yaml.safe_load(text)
    if not isinstance(doc, dict) or not isinstance(doc.get("jobs"), dict):
        raise ValueError(f"{path}: not a GitHub Actions workflow (no 'jobs' mapping)")
    lines = text.splitlines()
    out: list[Finding] = []
    triggers = _triggers(doc)
    prt = "pull_request_target" in triggers
    pr_like = prt or "pull_request" in triggers

    top_perms = doc.get("permissions")
    if top_perms == "write-all":
        out.append(Finding("GHA004", "high", _line_of(lines, "write-all"), "*",
                           "permissions: write-all on every job"))
    elif top_perms is None:
        jobs_missing = [n for n, j in doc["jobs"].items()
                        if isinstance(j, dict) and "permissions" not in j]
        if jobs_missing:
            out.append(Finding("GHA004", "low", 1, "*",
                               "no top-level permissions: block; token scope falls back "
                               "to repository default"))

    for name, job in doc["jobs"].items():
        if not isinstance(job, dict):
            continue
        name = str(name)
        if job.get("permissions") == "write-all":
            out.append(Finding("GHA004", "high", _line_of(lines, "write-all"), name,
                               "job requests permissions: write-all"))
        runs_on = job.get("runs-on", "")
        labels = runs_on if isinstance(runs_on, list) else [runs_on]
        if pr_like and "self-hosted" in [str(x) for x in labels]:
            out.append(Finding("GHA007", "medium", _line_of(lines, "self-hosted"), name,
                               "self-hosted runner reachable from pull-request events"))
        if isinstance(job.get("uses"), str):  # reusable workflow call
            _check_uses(job["uses"], name, lines, out)
        for step in job.get("steps") or []:
            if not isinstance(step, dict):
                continue
            uses = step.get("uses")
            if isinstance(uses, str):
                _check_uses(uses, name, lines, out)
                ref = str((step.get("with") or {}).get("ref", ""))
                if prt and uses.startswith("actions/checkout") and PR_HEAD_RE.search(ref):
                    out.append(Finding("GHA003", "critical", _line_of(lines, ref), name,
                                       "pwn request: PR head checked out under pull_request_target"))
            run = step.get("run")
            if isinstance(run, str):
                _check_run(run, name, lines, out)

    out.sort(key=lambda f: (-SEVERITY_ORDER.index(f.severity), f.line, f.rule))
    return Report(path, out)


def audit_path(path: Path) -> list[Report]:
    files = sorted([*path.glob("*.yml"), *path.glob("*.yaml")]) if path.is_dir() else [path]
    return [audit_text(f.read_text(encoding="utf-8"), str(f)) for f in files]


def format_report(rep: Report) -> str:
    rows = [f"{rep.path}  risk {rep.risk}/100  ({len(rep.findings)} findings)"]
    for f in rep.findings:
        rows.append(f"  L{f.line:<3} {f.severity.upper():<8} {f.rule}  [{f.job}] {f.message}")
    if not rep.findings:
        rows.append("  no issues found")
    return "\n".join(rows)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Audit GitHub Actions workflows for CI supply-chain risks.")
    ap.add_argument("paths", nargs="+", type=Path, help="workflow files or directories")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--fail-on", choices=SEVERITY_ORDER, default="high",
                    help="exit 1 if any finding is at least this severe (default: high)")
    args = ap.parse_args(argv)
    try:
        reports = [r for p in args.paths for r in audit_path(p)]
    except (OSError, ValueError, yaml.YAMLError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not reports:
        print("error: no workflow files found", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps([{"path": r.path, "risk": r.risk,
                           "findings": [asdict(f) for f in r.findings]} for r in reports], indent=2))
    else:
        print("\n\n".join(format_report(r) for r in reports))
    threshold = SEVERITY_ORDER.index(args.fail_on)
    failed = any(SEVERITY_ORDER.index(f.severity) >= threshold
                 for r in reports for f in r.findings)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
