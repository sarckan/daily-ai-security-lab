"""Set-Cookie Security Auditor.

Reads raw HTTP response headers (or a file with one ``Set-Cookie:`` line per
cookie), parses every cookie the way a browser does (RFC 6265bis attributes,
``__Secure-`` / ``__Host-`` prefixes) and checks it against 12 rules: missing
Secure / HttpOnly / SameSite, SameSite=None without Secure, broken prefixes,
Domain widening, long-lived sessions, guessable session IDs, client-side
authorisation flags, duplicates and foreign domains.

Each finding gets a severity; the run gets a 0-100 risk score, an A-F grade
and an exit code for CI (0 clean, 1 policy failure, 2 unreadable input).
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

SESSION_NAME = re.compile(r"sess|sid|auth|token|jwt|login|remember|csrf|xsrf", re.I)
AUTHZ_VALUE = re.compile(r"\b(role|is_?admin|admin|group|perm\w*|user_?type)\b\s*[=:]", re.I)
EMAIL_VALUE = re.compile(r"[\w.+-]+(@|%40)[\w-]+\.[\w.]+")
WEIGHTS = {"HIGH": 25, "MEDIUM": 10, "LOW": 3}
MIN_SESSION_BITS = 64  # OWASP Session Management Cheat Sheet
MAX_SESSION_DAYS = 30


@dataclass
class Cookie:
    """One parsed Set-Cookie header."""

    name: str
    value: str
    line: int
    attrs: dict[str, str] = field(default_factory=dict)

    @property
    def secure(self) -> bool:
        return "secure" in self.attrs

    @property
    def session_like(self) -> bool:
        return bool(SESSION_NAME.search(self.name))


@dataclass
class Finding:
    rule: str
    severity: str
    cookie: str
    line: int
    message: str


def parse_set_cookie(header: str, line: int = 0) -> Cookie | None:
    """Parse the value of one Set-Cookie header; None if it has no name=value pair."""
    parts = header.split(";")
    name, sep, value = parts[0].partition("=")
    if not sep or not name.strip():
        return None
    cookie = Cookie(name.strip(), value.strip().strip('"'), line)
    for raw in parts[1:]:
        key, _, val = raw.partition("=")
        key = key.strip().lower()
        if key:
            cookie.attrs[key] = val.strip()
    return cookie


def parse_headers(text: str) -> list[Cookie]:
    """Collect every Set-Cookie header from raw response headers."""
    cookies: list[Cookie] = []
    for number, line in enumerate(text.splitlines(), start=1):
        key, sep, rest = line.partition(":")
        if sep and key.strip().lower() == "set-cookie":
            cookie = parse_set_cookie(rest, number)
            if cookie:
                cookies.append(cookie)
    return cookies


def entropy_bits(value: str) -> float:
    """Upper-bound entropy estimate: length x log2(size of the alphabet used)."""
    if not value:
        return 0.0
    if re.fullmatch(r"\d+", value):
        alphabet = 10
    elif re.fullmatch(r"[0-9a-f]+", value) or re.fullmatch(r"[0-9A-F]+", value):
        alphabet = 16
    elif re.fullmatch(r"[0-9a-z]+", value) or re.fullmatch(r"[0-9A-Z]+", value):
        alphabet = 36
    elif re.fullmatch(r"[0-9A-Za-z]+", value):
        alphabet = 62
    else:
        alphabet = 64
    return len(value) * math.log2(alphabet)


def lifetime_days(cookie: Cookie) -> float | None:
    """Lifetime from Max-Age (preferred, as in browsers) or Expires; None = session cookie."""
    if "max-age" in cookie.attrs:
        try:
            return int(cookie.attrs["max-age"]) / 86400
        except ValueError:
            return None
    if "expires" in cookie.attrs:
        try:
            expires = parsedate_to_datetime(cookie.attrs["expires"])
            return (expires - datetime.now(timezone.utc)).total_seconds() / 86400
        except (TypeError, ValueError):
            return None
    return None


def domain_matches(domain: str, host: str) -> bool:
    domain = domain.lstrip(".").lower()
    host = host.lower()
    return host == domain or host.endswith("." + domain)


def audit_cookie(cookie: Cookie, host: str | None) -> list[Finding]:
    """Apply rules C01-C10 and C12 to a single cookie."""
    out: list[Finding] = []

    def add(rule: str, severity: str, message: str) -> None:
        out.append(Finding(rule, severity, cookie.name, cookie.line, message))

    session = cookie.session_like
    samesite = cookie.attrs.get("samesite", "").lower()
    domain = cookie.attrs.get("domain", "")

    if not cookie.secure:
        add("C01", "HIGH" if session else "MEDIUM", "no Secure flag: sent over plain HTTP")
    if session and "httponly" not in cookie.attrs and "csrf" not in cookie.name.lower() \
            and "xsrf" not in cookie.name.lower():
        add("C02", "HIGH", "session cookie without HttpOnly: readable by any XSS")
    if not samesite:
        add("C03", "MEDIUM" if session else "LOW", "no SameSite: cross-site behaviour left to browser defaults")
    elif samesite == "none" and not cookie.secure:
        add("C04", "HIGH", "SameSite=None without Secure: browsers reject this cookie")
    if cookie.name.startswith("__Secure-") and not cookie.secure:
        add("C05", "HIGH", "__Secure- prefix without Secure: browsers reject this cookie")
    if cookie.name.startswith("__Host-"):
        problems = [p for p, bad in (("Secure missing", not cookie.secure),
                                     ("Path must be /", cookie.attrs.get("path") != "/"),
                                     ("Domain not allowed", bool(domain))) if bad]
        if problems:
            add("C06", "HIGH", "__Host- prefix broken: " + ", ".join(problems))
    if session and domain:
        add("C07", "MEDIUM", f"Domain={domain} shares the session with every subdomain")
    days = lifetime_days(cookie)
    if session and days is not None and days > MAX_SESSION_DAYS:
        add("C08", "MEDIUM", f"session lives {days:.0f} days (> {MAX_SESSION_DAYS})")
    bits = entropy_bits(cookie.value)
    if session and cookie.value and bits < MIN_SESSION_BITS:
        add("C09", "HIGH", f"session ID has ~{bits:.0f} bits of entropy (< {MIN_SESSION_BITS}): guessable")
    flag_cookie = bool(re.search(r"admin|role", cookie.name, re.I)) and cookie.value.lower() in {"admin", "true", "1"}
    if AUTHZ_VALUE.search(cookie.value) or flag_cookie:
        add("C10", "MEDIUM", "authorisation decision stored client-side in the cookie value")
    elif EMAIL_VALUE.search(cookie.value):
        add("C10", "MEDIUM", "personal data (e-mail address) stored in the cookie value")
    if host and domain and not domain_matches(domain, host):
        add("C12", "LOW", f"Domain={domain} does not match host {host}: browsers ignore it")
    return out


def audit(cookies: list[Cookie], host: str | None = None) -> list[Finding]:
    """Audit all cookies, including the cross-cookie duplicate rule C11."""
    findings: list[Finding] = []
    seen: dict[str, Cookie] = {}
    for cookie in cookies:
        findings.extend(audit_cookie(cookie, host))
        first = seen.get(cookie.name)
        if first and first.attrs != cookie.attrs:
            findings.append(Finding("C11", "LOW", cookie.name, cookie.line,
                                    f"set again with different attributes (first on line {first.line})"))
        seen.setdefault(cookie.name, cookie)
    return findings


def risk_score(findings: list[Finding]) -> int:
    return min(100, sum(WEIGHTS[f.severity] for f in findings))


def grade(score: int) -> str:
    for limit, letter in ((0, "A"), (15, "B"), (35, "C"), (60, "D")):
        if score <= limit:
            return letter
    return "F"


def render(cookies: list[Cookie], findings: list[Finding]) -> str:
    lines = [f"Cookies: {len(cookies)}   findings: {len(findings)}", ""]
    for cookie in cookies:
        mine = [f for f in findings if f.cookie == cookie.name and f.line == cookie.line]
        tag = "session" if cookie.session_like else "other"
        lines.append(f"{cookie.name} (line {cookie.line}, {tag}): " + ("OK" if not mine else f"{len(mine)} issue(s)"))
        for f in mine:
            lines.append(f"  {f.severity:<6} {f.rule}  {f.message}")
    score = risk_score(findings)
    lines += ["", f"Risk score: {score}/100   grade: {grade(score)}"]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit Set-Cookie headers for security flags.")
    parser.add_argument("file", help="raw HTTP response headers or Set-Cookie lines ('-' for stdin)")
    parser.add_argument("--host", help="host that sent the headers (checks Domain attributes)")
    parser.add_argument("--fail-on", choices=["HIGH", "MEDIUM", "LOW"], default="HIGH",
                        help="exit 1 if any finding is at least this severe (default HIGH)")
    parser.add_argument("--json", action="store_true", help="print JSON instead of a report")
    args = parser.parse_args(argv)
    try:
        text = sys.stdin.read() if args.file == "-" else Path(args.file).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        print(f"error: cannot read {args.file}: {exc}", file=sys.stderr)
        return 2
    cookies = parse_headers(text)
    if not cookies:
        print("error: no Set-Cookie headers found", file=sys.stderr)
        return 2
    findings = audit(cookies, args.host)
    if args.json:
        score = risk_score(findings)
        print(json.dumps({"cookies": len(cookies), "score": score, "grade": grade(score),
                          "findings": [asdict(f) for f in findings]}, indent=2))
    else:
        print(render(cookies, findings))
    order = ["LOW", "MEDIUM", "HIGH"]
    threshold = order.index(args.fail_on)
    return 1 if any(order.index(f.severity) >= threshold for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
