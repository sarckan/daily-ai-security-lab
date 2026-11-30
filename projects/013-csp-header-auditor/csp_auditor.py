"""Content-Security-Policy Header Auditor.

Parses a Content-Security-Policy header offline and explains how much
cross-site scripting (XSS) protection it really gives. Flags the
patterns that quietly turn a CSP into decoration: 'unsafe-inline' and
'unsafe-eval' scripts, wildcard or scheme-only sources, CDN allowlists
that host script gadgets, missing object-src / base-uri /
frame-ancestors, plain-http sources and misspelled directives.

Usage:
    python csp_auditor.py examples/weak_policy.txt
    python csp_auditor.py --policy "default-src 'self'; script-src 'self'"
    python csp_auditor.py --json --fail-on medium examples/strict_policy.txt
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

SEVERITY_WEIGHT: dict[str, int] = {"critical": 40, "high": 25, "medium": 10, "low": 5}
SEVERITY_ORDER: list[str] = ["low", "medium", "high", "critical"]

KNOWN_DIRECTIVES: frozenset[str] = frozenset({
    "default-src", "script-src", "script-src-elem", "script-src-attr",
    "style-src", "style-src-elem", "style-src-attr", "img-src", "font-src",
    "connect-src", "media-src", "object-src", "frame-src", "child-src",
    "worker-src", "manifest-src", "base-uri", "form-action",
    "frame-ancestors", "report-uri", "report-to", "sandbox",
    "upgrade-insecure-requests", "require-trusted-types-for",
    "trusted-types", "block-all-mixed-content", "fenced-frame-src",
})
# Public CDNs / APIs that serve old Angular, JSONP endpoints or arbitrary
# npm files: allowlisting them lets an attacker load a "script gadget".
GADGET_HOSTS: tuple[str, ...] = (
    "cdnjs.cloudflare.com", "cdn.jsdelivr.net", "unpkg.com",
    "ajax.googleapis.com", "www.googleapis.com", "*.googleapis.com",
    "raw.githubusercontent.com", "*.github.io", "accounts.google.com",
    "www.google.com", "*.google.com", "*.cloudfront.net", "*.amazonaws.com",
)
SCHEME_ONLY: frozenset[str] = frozenset({"http:", "https:", "data:", "blob:", "*"})


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    directive: str
    message: str


@dataclass
class Report:
    policy: dict[str, list[str]]
    findings: list[Finding]

    @property
    def risk(self) -> int:
        return min(100, sum(SEVERITY_WEIGHT[f.severity] for f in self.findings))

    @property
    def grade(self) -> str:
        for limit, letter in ((0, "A"), (15, "B"), (35, "C"), (60, "D")):
            if self.risk <= limit:
                return letter
        return "F"


def parse_policy(header: str) -> dict[str, list[str]]:
    """Parse a CSP header value into {directive: [sources]}.

    Accepts an optional ``Content-Security-Policy:`` prefix. Directive
    names are case-insensitive; as in browsers, the first occurrence of
    a duplicated directive wins.
    """
    text = header.strip()
    if text.lower().startswith("content-security-policy"):
        text = text.split(":", 1)[1] if ":" in text else ""
    policy: dict[str, list[str]] = {}
    for chunk in text.split(";"):
        tokens = chunk.split()
        if not tokens:
            continue
        name = tokens[0].lower()
        if name not in policy:
            policy[name] = tokens[1:]
    return policy


def _effective(policy: dict[str, list[str]], directive: str) -> tuple[str, list[str]] | None:
    """Return (directive actually used, sources), falling back to default-src."""
    if directive in policy:
        return directive, policy[directive]
    if "default-src" in policy:
        return "default-src", policy["default-src"]
    return None


def _has_nonce_or_hash(sources: list[str]) -> bool:
    return any(s.lower().startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in sources)


def _host_of(source: str) -> str:
    host = source.lower().split("://", 1)[-1]
    return host.split("/", 1)[0].split(":", 1)[0]


def audit(policy: dict[str, list[str]]) -> list[Finding]:
    """Run every rule against a parsed policy and return the findings."""
    out: list[Finding] = []
    script = _effective(policy, "script-src")

    if script is None:
        out.append(Finding("CSP001", "critical", "script-src",
                           "no script-src or default-src: scripts from anywhere are allowed"))
    else:
        name, srcs = script
        lowered = [s.lower() for s in srcs]
        strong = _has_nonce_or_hash(srcs)
        dynamic = "'strict-dynamic'" in lowered and strong
        if "'unsafe-inline'" in lowered and not strong:
            out.append(Finding("CSP002", "critical", name,
                               "'unsafe-inline' lets any injected <script> run (use nonces or hashes)"))
        if "'unsafe-eval'" in lowered:
            out.append(Finding("CSP003", "high", name,
                               "'unsafe-eval' allows eval()/new Function() on attacker strings"))
        if not dynamic:
            wild = [s for s in lowered if s in SCHEME_ONLY or _host_of(s) == "*"]
            if wild:
                out.append(Finding("CSP004", "high", name,
                                   f"wildcard/scheme-only source {', '.join(wild)} allows scripts from any host"))
            gadgets = [s for s in lowered if _host_of(s) in GADGET_HOSTS]
            if gadgets:
                out.append(Finding("CSP005", "medium", name,
                                   f"allowlisted CDN {', '.join(gadgets)} hosts bypass gadgets (prefer nonces + 'strict-dynamic')"))

    obj = _effective(policy, "object-src")
    if obj is None or [s.lower() for s in obj[1]] != ["'none'"]:
        out.append(Finding("CSP006", "high", "object-src",
                           "object-src is not 'none': <object>/<embed> plugins can run code"))
    if "base-uri" not in policy:
        out.append(Finding("CSP007", "medium", "base-uri",
                           "missing base-uri: an injected <base> tag can hijack relative script URLs"))
    if "frame-ancestors" not in policy:
        out.append(Finding("CSP008", "medium", "frame-ancestors",
                           "missing frame-ancestors: any site can frame this page (clickjacking)"))

    for name, srcs in policy.items():
        insecure = [s for s in srcs if s.lower().startswith("http://")]
        if insecure:
            out.append(Finding("CSP009", "medium", name,
                               f"plain-http source {', '.join(insecure)} can be swapped on the network"))
        if name not in KNOWN_DIRECTIVES:
            out.append(Finding("CSP010", "low", name,
                               f"unknown directive '{name}' is ignored by browsers (typo?)"))
    if "report-uri" not in policy and "report-to" not in policy:
        out.append(Finding("CSP011", "low", "report-to",
                           "no report-uri/report-to: violations and attacks go unnoticed"))
    return out


def audit_header(header: str) -> Report:
    policy = parse_policy(header)
    return Report(policy=policy, findings=audit(policy))


def format_report(label: str, report: Report) -> str:
    n = len(report.policy)
    lines = [f"{label}  {n} directive{'s' if n != 1 else ''}  risk {report.risk}/100  "
             f"grade {report.grade}  ({len(report.findings)} findings)"]
    for f in sorted(report.findings, key=lambda f: -SEVERITY_ORDER.index(f.severity)):
        lines.append(f"  {f.severity.upper():<8} {f.rule}  {f.directive}: {f.message}")
    if not report.findings:
        lines.append("  no issues found")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit a Content-Security-Policy header offline.")
    parser.add_argument("file", nargs="?", help="text file containing the header (or '-' for stdin)")
    parser.add_argument("--policy", help="policy string to audit instead of a file")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--fail-on", choices=SEVERITY_ORDER, default="high",
                        help="exit 1 if any finding is at or above this severity (default: high)")
    args = parser.parse_args(argv)

    if args.policy is not None:
        label, header = "<policy>", args.policy
    elif args.file:
        try:
            header = sys.stdin.read() if args.file == "-" else Path(args.file).read_text(encoding="utf-8")
        except OSError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        label = "<stdin>" if args.file == "-" else args.file
    else:
        parser.print_usage(sys.stderr)
        return 2
    header = " ".join(header.split())
    if not header:
        print("error: empty policy", file=sys.stderr)
        return 2

    report = audit_header(header)
    if args.json:
        print(json.dumps({"source": label, "risk": report.risk, "grade": report.grade,
                          "policy": report.policy,
                          "findings": [asdict(f) for f in report.findings]}, indent=2))
    else:
        print(format_report(label, report))
    threshold = SEVERITY_ORDER.index(args.fail_on)
    return int(any(SEVERITY_ORDER.index(f.severity) >= threshold for f in report.findings))


if __name__ == "__main__":
    raise SystemExit(main())
