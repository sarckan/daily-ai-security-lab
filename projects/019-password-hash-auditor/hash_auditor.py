"""Password Hash Auditor.

Audits a dump of stored password hashes (``user:hash`` lines, as in an
htpasswd file, a shadow export or a database query) *without cracking
anything*. Every hash is identified by its format, its parameters are
checked against the OWASP Password Storage Cheat Sheet minimums, and
accounts that share an identical hash are flagged. The result is a
per-account rating, a 0-100 risk score and CI-friendly exit codes.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path

WEIGHTS = {"critical": 40, "high": 30, "medium": 15}
RATING = {0: "STRONG", 15: "LEGACY", 30: "WEAK", 40: "BROKEN"}

# OWASP minimums. Argon2id: any (memory KiB, iterations) pair at or above one row.
ARGON2ID_MIN = [(47104, 1), (19456, 2), (12288, 3), (9216, 4), (7168, 5)]
BCRYPT_MIN_COST = 10
SCRYPT_MIN_LN, SCRYPT_MIN_R = 17, 8
PBKDF2_MIN = {"sha1": 1_300_000, "sha256": 600_000, "sha512": 210_000}
RAW_HEX = {32: "MD5 or NTLM", 40: "SHA-1", 64: "SHA-256", 128: "SHA-512"}
LOCKED = {"", "*", "!", "!!", "x", "!*"}
B64 = r"[A-Za-z0-9+/.=_-]"


@dataclass
class Finding:
    rule: str
    severity: str
    detail: str


@dataclass
class Account:
    user: str
    line: int
    scheme: str
    params: dict[str, int] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)

    @property
    def weight(self) -> int:
        return max((WEIGHTS[f.severity] for f in self.findings), default=0)

    @property
    def rating(self) -> str:
        return RATING[self.weight]


@dataclass
class Report:
    source: str
    accounts: list[Account]
    skipped: list[str]

    @property
    def score(self) -> int:
        if not self.accounts:
            return 0
        total = sum(a.weight for a in self.accounts)
        return round(100 * total / (40 * len(self.accounts)))

    @property
    def verdict(self) -> str:
        weights = {a.weight for a in self.accounts}
        if 40 in weights:
            return "FAIL"
        return "WARN" if any(weights) else "PASS"


def identify(h: str) -> tuple[str, dict[str, int]]:
    """Return (scheme name, numeric parameters) for a stored hash string."""
    if m := re.fullmatch(r"\$(argon2(?:id|i|d))\$(?:v=\d+\$)?m=(\d+),t=(\d+),p=(\d+)\$.+", h):
        return m[1], {"m": int(m[2]), "t": int(m[3]), "p": int(m[4])}
    if m := re.fullmatch(r"\$2[abxy]?\$(\d{2})\$[./A-Za-z0-9]{53}", h):
        return "bcrypt", {"cost": int(m[1])}
    if m := re.fullmatch(r"\$scrypt\$ln=(\d+),r=(\d+),p=(\d+)\$.+", h):
        return "scrypt", {"ln": int(m[1]), "r": int(m[2]), "p": int(m[3])}
    if m := re.fullmatch(r"(?:\$pbkdf2(?:-(sha256|sha512))?\$|pbkdf2_(sha256|sha1)\$)(\d+)\$.+", h):
        digest = m[1] or m[2] or "sha1"
        return f"pbkdf2-{digest}", {"iterations": int(m[3])}
    if h.startswith("$y$") or h.startswith("$gy$"):
        return "yescrypt", {}
    if m := re.fullmatch(r"\$([56])\$(?:rounds=(\d+)\$)?[^$]{1,16}\$[./A-Za-z0-9]+", h):
        return ("sha512crypt" if m[1] == "6" else "sha256crypt"), {"rounds": int(m[2] or 5000)}
    if re.fullmatch(r"\$1\$[^$]{1,8}\$[./A-Za-z0-9]{22}", h):
        return "md5crypt", {}
    if re.fullmatch(r"\$apr1\$[^$]{1,8}\$[./A-Za-z0-9]{22}", h):
        return "apr1-md5", {}
    if m := re.fullmatch(r"\{(SSHA|SMD5|SSHA256|SSHA512)\}" + B64 + "+", h, re.I):
        return f"ldap-{m[1].lower()}", {}
    if m := re.fullmatch(r"\{(SHA|MD5|SHA256|SHA512)\}" + B64 + "+", h, re.I):
        return f"ldap-{m[1].lower()} (unsalted)", {}
    if re.fullmatch(r"[0-9a-fA-F]+", h) and len(h) in RAW_HEX:
        return f"raw {RAW_HEX[len(h)]}", {}
    if re.fullmatch(r"[./A-Za-z0-9]{13}", h):
        return "des-crypt", {}
    return "unrecognised", {}


def check_scheme(scheme: str, p: dict[str, int]) -> list[Finding]:
    """Apply the storage policy to one identified hash."""
    if scheme == "argon2id":
        if not any(p["m"] >= m and p["t"] >= t for m, t in ARGON2ID_MIN):
            return [Finding("WEAK_PARAMS", "high",
                            f"argon2id m={p['m']} KiB, t={p['t']} is below OWASP (m=19456, t=2)")]
        return []
    if scheme in ("argon2i", "argon2d"):
        return [Finding("LEGACY_SCHEME", "medium", f"{scheme}: prefer argon2id")]
    if scheme == "bcrypt":
        if p["cost"] < BCRYPT_MIN_COST:
            return [Finding("WEAK_PARAMS", "high",
                            f"bcrypt cost {p['cost']} < {BCRYPT_MIN_COST} "
                            f"({2 ** (BCRYPT_MIN_COST - p['cost'])}x too fast)")]
        return []
    if scheme == "scrypt":
        if p["ln"] < SCRYPT_MIN_LN or p["r"] < SCRYPT_MIN_R:
            return [Finding("WEAK_PARAMS", "high",
                            f"scrypt N=2^{p['ln']}, r={p['r']} is below N=2^17, r=8")]
        return []
    if scheme.startswith("pbkdf2-"):
        need = PBKDF2_MIN[scheme.split("-")[1]]
        if p["iterations"] < need:
            return [Finding("WEAK_PARAMS", "high",
                            f"{scheme} {p['iterations']:,} iterations < {need:,}")]
        return []
    if scheme == "yescrypt":
        return []
    if scheme in ("sha512crypt", "sha256crypt"):
        return [Finding("LEGACY_SCHEME", "medium",
                        f"{scheme} rounds={p['rounds']:,}: salted but not memory-hard")]
    if scheme.startswith("raw ") or scheme.endswith("(unsalted)"):
        return [Finding("UNSALTED_FAST_HASH", "critical",
                        f"{scheme}: no salt, no work factor, rainbow-table friendly")]
    if scheme in ("md5crypt", "apr1-md5", "des-crypt") or scheme.startswith("ldap-s"):
        return [Finding("BROKEN_SCHEME", "critical", f"{scheme} is fast enough to brute-force on a GPU")]
    return [Finding("PLAINTEXT_SUSPECT", "critical", "matches no known hash format; may be plaintext")]


def audit_lines(lines: list[str], source: str = "<input>") -> Report:
    """Audit ``user:hash[:...]`` lines; ``#`` comments and blank lines are ignored."""
    accounts: list[Account] = []
    skipped: list[str] = []
    by_hash: dict[str, list[Account]] = defaultdict(list)
    for no, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        user, _, rest = line.partition(":")
        h = rest.split(":", 1)[0]  # shadow lines carry extra fields after the hash
        if h.startswith("!") and h not in LOCKED:
            h = h.lstrip("!")  # locked account, but the hash may be unlocked later
        if h in LOCKED and h != "":
            skipped.append(user)
            continue
        if h == "":
            acc = Account(user, no, "empty")
            acc.findings.append(Finding("EMPTY_PASSWORD", "critical", "no password set"))
            accounts.append(acc)
            continue
        scheme, params = identify(h)
        acc = Account(user, no, scheme, params, check_scheme(scheme, params))
        accounts.append(acc)
        by_hash[h].append(acc)
    for group in by_hash.values():
        if len(group) > 1:
            names = ", ".join(a.user for a in group)
            for acc in group:
                acc.findings.append(Finding("SHARED_HASH", "high",
                                            f"{names} share one hash: same password, no unique salt"))
    return Report(source, accounts, skipped)


def audit_file(path: Path) -> Report:
    return audit_lines(path.read_text(encoding="utf-8").splitlines(), path.name)


def label(acc: Account) -> str:
    if not acc.params:
        return acc.scheme
    return f"{acc.scheme}({','.join(f'{k}={v}' for k, v in acc.params.items())})"


def render(report: Report) -> str:
    out = [f"Audited {len(report.accounts)} accounts from {report.source}"
           + (f" ({len(report.skipped)} locked skipped)" if report.skipped else "")]
    for acc in report.accounts:
        out.append(f"{acc.rating:<7} {acc.user:<8} {label(acc)}")
        for f in acc.findings:
            out.append(f"        - {f.rule}: {f.detail}")
    counts = {r: sum(a.rating == r for a in report.accounts) for r in RATING.values()}
    summary = ", ".join(f"{n} {r.lower()}" for r, n in counts.items() if n)
    out.append(f"Risk: {report.score}/100  verdict: {report.verdict}  ({summary})")
    return "\n".join(out)


def to_json(report: Report) -> str:
    return json.dumps({
        "source": report.source, "score": report.score, "verdict": report.verdict,
        "skipped": report.skipped,
        "accounts": [{**asdict(a), "rating": a.rating} for a in report.accounts],
    }, indent=2)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Audit stored password hashes against OWASP minimums.")
    ap.add_argument("file", type=Path, help="file of user:hash lines")
    ap.add_argument("--json", action="store_true", help="print a JSON report")
    args = ap.parse_args(argv)
    if not args.file.is_file():
        print(f"error: {args.file} not found", file=sys.stderr)
        return 3
    report = audit_file(args.file)
    print(to_json(report) if args.json else render(report))
    return {"PASS": 0, "WARN": 1, "FAIL": 2}[report.verdict]


if __name__ == "__main__":
    sys.exit(main())
