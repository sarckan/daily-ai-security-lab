"""CORS Policy Auditor.

Audits a Cross-Origin Resource Sharing (CORS) policy offline. The policy is
described in a small JSON file; the auditor runs static rules on it and then
*replays* attacker-style origins (derived from your own trusted domains)
through the same matching logic your server uses, so every bypass comes with
the exact Origin header that gets through.

Usage:
    python cors_auditor.py examples/weak_policy.json
    python cors_auditor.py examples/strong_policy.json --json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

WEIGHTS: dict[str, int] = {"CRITICAL": 40, "HIGH": 25, "MEDIUM": 10, "LOW": 3}
SENSITIVE_EXPOSED = {"authorization", "set-cookie", "x-api-key", "x-csrf-token"}
REGEX_MODES = ("match", "fullmatch", "search")


@dataclass
class Policy:
    """The CORS settings of one endpoint or app."""

    allow_origins: list[str] = field(default_factory=list)
    allow_origin_regex: str | None = None
    regex_mode: str = "match"  # how the server applies the regex (re.match by default)
    reflect_origin: bool = False
    allow_credentials: bool = False
    allow_methods: list[str] = field(default_factory=lambda: ["GET"])
    allow_headers: list[str] = field(default_factory=list)
    expose_headers: list[str] = field(default_factory=list)
    max_age: int = 0
    trusted: list[str] = field(default_factory=list)  # domains you intend to trust

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Policy":
        known = {k: v for k, v in data.items() if k in cls.__dataclass_fields__}
        policy = cls(**known)
        if policy.regex_mode not in REGEX_MODES:
            raise ValueError(f"regex_mode must be one of {REGEX_MODES}")
        if policy.allow_origin_regex:
            re.compile(policy.allow_origin_regex)
        return policy

    def allows(self, origin: str) -> bool:
        """Return True if the server would echo this Origin as allowed."""
        if self.reflect_origin or "*" in self.allow_origins:
            return True
        if origin in self.allow_origins:
            return True
        if self.allow_origin_regex and origin != "null":
            matcher = getattr(re, self.regex_mode)
            return matcher(self.allow_origin_regex, origin) is not None
        return False


@dataclass
class Probe:
    origin: str
    kind: str
    trusted: bool


@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    origin: str | None = None


@dataclass
class Report:
    findings: list[Finding]
    probes: list[tuple[str, str, bool, bool]]  # origin, kind, trusted, allowed
    score: int
    grade: str
    exit_code: int


def trusted_domains(policy: Policy) -> list[str]:
    if policy.trusted:
        return [d.lower().strip(".") for d in policy.trusted]
    hosts = {urlsplit(o).hostname or "" for o in policy.allow_origins if "://" in o}
    return sorted(h for h in hosts if h)


def is_trusted(origin: str, domains: list[str]) -> bool:
    parts = urlsplit(origin)
    host = (parts.hostname or "").lower()
    if parts.scheme != "https" or not host:
        return False
    return any(host == d or host.endswith("." + d) for d in domains)


def make_probes(policy: Policy) -> list[Probe]:
    """Build legitimate and attacker-style origins from the trusted domains."""
    domains = trusted_domains(policy)
    hosts = list(domains)
    for o in policy.allow_origins:
        h = urlsplit(o).hostname if "://" in o else None
        if h and h not in hosts:
            hosts.append(h)
    raw: list[tuple[str, str]] = [("null", "null origin"), ("https://attacker.test", "foreign site")]
    for d in domains:
        raw += [(f"https://{d}", "trusted"), (f"https://app.{d}", "trusted subdomain")]
    for h in hosts:
        raw += [(f"https://{h}.attacker.test", "suffix append"), (f"http://{h}", "plain http")]
        if h in domains:  # gluing a prefix onto a subdomain stays inside the trusted zone
            raw.append((f"https://attacker{h}", "prefix join"))
        if "." in h:
            raw.append((f"https://{h.replace('.', 'x', 1)}", "unescaped dot"))
    seen: set[str] = set()
    probes: list[Probe] = []
    for origin, kind in raw:
        if origin not in seen:
            seen.add(origin)
            probes.append(Probe(origin, kind, is_trusted(origin, domains)))
    return probes


def static_findings(p: Policy) -> list[Finding]:
    out: list[Finding] = []
    creds = p.allow_credentials
    if "*" in p.allow_origins and creds:
        out.append(Finding("CORS001", "HIGH", "'*' origin with credentials: browsers reject it, so servers often fall back to reflecting the Origin"))
    elif "*" in p.allow_origins:
        out.append(Finding("CORS012", "LOW", "'*' origin: any site can read responses; fine only for public, cookie-less data"))
    if p.reflect_origin:
        sev = "CRITICAL" if creds else "HIGH"
        out.append(Finding("CORS002", sev, "Origin header is reflected: every website is trusted" + (" with the user's cookies" if creds else "")))
    if "null" in p.allow_origins:
        sev = "CRITICAL" if creds else "HIGH"
        out.append(Finding("CORS003", sev, "'null' origin allowed: sandboxed iframes and file:// pages send it"))
    for o in p.allow_origins:
        if o.startswith("http://"):
            out.append(Finding("CORS005", "MEDIUM", "plain-http origin allowed: a network attacker can inject script into it", o))
    rx = p.allow_origin_regex
    if rx:
        if re.search(r"(?<!\\)\.(?![*+?{])", rx):
            out.append(Finding("CORS006", "MEDIUM", "unescaped '.' in origin regex matches any character", rx))
        if p.regex_mode != "fullmatch" and not rx.endswith("$"):
            out.append(Finding("CORS007", "MEDIUM", f"origin regex not anchored with '$' under re.{p.regex_mode}", rx))
        if p.regex_mode == "search" and not rx.startswith("^"):
            out.append(Finding("CORS007", "MEDIUM", "origin regex not anchored with '^' under re.search", rx))
    if creds and "*" in [m.upper() for m in p.allow_methods]:
        out.append(Finding("CORS008", "LOW", "all methods allowed with credentials; list only the ones you need"))
    if creds and "*" in p.allow_headers:
        out.append(Finding("CORS009", "LOW", "all request headers allowed with credentials"))
    for h in p.expose_headers:
        if h.lower() in SENSITIVE_EXPOSED:
            out.append(Finding("CORS010", "MEDIUM", "sensitive response header exposed to scripts", h))
    if p.max_age > 86400:
        out.append(Finding("CORS011", "LOW", f"preflight cached for {p.max_age}s (> 1 day): policy fixes take long to apply"))
    return out


def audit(policy: Policy) -> Report:
    findings = static_findings(policy)
    probes = make_probes(policy)
    results = [(pr.origin, pr.kind, pr.trusted, policy.allows(pr.origin)) for pr in probes]
    blanket = policy.reflect_origin or "*" in policy.allow_origins
    if not blanket:
        for origin, kind, trusted, allowed in results:
            if allowed and not trusted and origin != "null":
                sev = "CRITICAL" if policy.allow_credentials else "HIGH"
                findings.append(Finding("CORS004", sev, f"bypass: {kind} origin is allowed", origin))
    score = min(100, sum(WEIGHTS[f.severity] for f in findings))
    grade = "A" if score == 0 else "B" if score <= 10 else "C" if score <= 25 else "D" if score <= 50 else "F"
    sevs = {f.severity for f in findings}
    exit_code = 2 if sevs & {"CRITICAL", "HIGH"} else 1 if "MEDIUM" in sevs else 0
    order = list(WEIGHTS)
    findings.sort(key=lambda f: (order.index(f.severity), f.rule))
    return Report(findings, results, score, grade, exit_code)


def render(report: Report, name: str) -> str:
    lines = [f"CORS audit: {name}", "", "Origin probes:"]
    for origin, kind, trusted, allowed in report.probes:
        verdict = "ALLOWED" if allowed else "blocked"
        flag = "  <-- bypass" if allowed and not trusted else ""
        lines.append(f"  {verdict:<8} {origin:<35} ({kind}){flag}")
    lines += ["", "Findings:"]
    if not report.findings:
        lines.append("  none")
    for f in report.findings:
        extra = f"  [{f.origin}]" if f.origin else ""
        lines.append(f"  {f.severity:<8} {f.rule}  {f.message}{extra}")
    lines += ["", f"Risk score: {report.score}/100  Grade: {report.grade}"]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Audit a CORS policy (JSON) offline.")
    ap.add_argument("policy", type=Path, help="policy JSON file")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    args = ap.parse_args(argv)
    try:
        policy = Policy.from_dict(json.loads(args.policy.read_text(encoding="utf-8")))
    except (OSError, ValueError, TypeError, re.error) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3
    report = audit(policy)
    if args.json:
        print(json.dumps(asdict(report), indent=2))
    else:
        print(render(report, args.policy.name))
    return report.exit_code


if __name__ == "__main__":
    sys.exit(main())
