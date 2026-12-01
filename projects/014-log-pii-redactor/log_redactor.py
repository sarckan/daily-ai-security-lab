#!/usr/bin/env python3
"""Log PII Redactor: scrub personal data and secrets from log files before sharing them.

Detectors run in a fixed priority order (secrets first, then personal data).
Each match is checked (Luhn for cards, mod-97 for IBANs, octet range for IPs)
so random digit runs are not destroyed. Personal data is replaced with a keyed
pseudonym (HMAC-SHA256), so the same e-mail or IP always maps to the same token
and you can still follow one user through the log without seeing who they are.
Secrets are replaced outright: nobody needs to correlate passwords.

Standard library only, Python 3.11+.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable

Validator = Callable[[str], bool]


def luhn_ok(digits: str) -> bool:
    """Return True if a 13-19 digit string passes the Luhn checksum used by payment cards."""
    if not digits.isdigit() or not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def iban_ok(raw: str) -> bool:
    """Return True if the text is an IBAN with a valid ISO 13616 mod-97 check."""
    iban = raw.replace(" ", "").upper()
    if not 15 <= len(iban) <= 34 or not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]+", iban):
        return False
    rearranged = iban[4:] + iban[:4]
    number = "".join(str(int(c, 36)) for c in rearranged)
    return int(number) % 97 == 1


def ipv4_ok(raw: str) -> bool:
    """Return True if every octet is 0-255 and has no leading zero."""
    parts = raw.split(".")
    return len(parts) == 4 and all(p.isdigit() and int(p) <= 255 and (p == "0" or not p.startswith("0")) for p in parts)


@dataclass(frozen=True)
class Detector:
    kind: str
    pattern: re.Pattern[str]
    group: int = 0                       # which regex group holds the sensitive value
    validator: Validator | None = None
    secret: bool = False                 # secrets are masked, personal data is pseudonymised


DETECTORS: tuple[Detector, ...] = (
    Detector("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*"), secret=True),
    Detector("BEARER", re.compile(r"(?i)\bbearer\s+([A-Za-z0-9._~+/=-]{8,})"), group=1, secret=True),
    Detector("SECRET", re.compile(
        r"(?i)\b(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)\s*[=:]\s*\"?([^\s\"&,;]+)"),
        group=1, secret=True),
    Detector("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b")),
    Detector("IBAN", re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,30}\b"), validator=iban_ok),
    Detector("CARD", re.compile(r"\b\d(?:[ -]?\d){12,18}\b"),
             validator=lambda s: luhn_ok(re.sub(r"[ -]", "", s))),
    Detector("IPV4", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), validator=ipv4_ok),
)
KINDS = tuple(d.kind for d in DETECTORS)


@dataclass
class Report:
    lines: int = 0
    lines_changed: int = 0
    counts: Counter[str] = field(default_factory=Counter)
    unique: dict[str, set[str]] = field(default_factory=dict)

    @property
    def total(self) -> int:
        return sum(self.counts.values())

    def as_dict(self) -> dict[str, object]:
        return {
            "lines": self.lines,
            "lines_changed": self.lines_changed,
            "total": self.total,
            "by_kind": {k: self.counts[k] for k in KINDS if self.counts[k]},
            "unique_values": {k: len(v) for k, v in self.unique.items()},
        }


class Redactor:
    """Finds sensitive spans in a line and replaces them, keeping a running report."""

    def __init__(self, key: bytes, kinds: Iterable[str] = KINDS) -> None:
        self.key = key
        wanted = set(kinds)
        self.detectors = [d for d in DETECTORS if d.kind in wanted]
        self.report = Report()

    @staticmethod
    def normalise(kind: str, value: str) -> str:
        """Canonical form, so '4111 1111 ...' and '4111-1111-...' get the same pseudonym."""
        if kind in ("CARD", "IBAN"):
            value = re.sub(r"[ -]", "", value)
        return value.lower()

    def pseudonym(self, kind: str, value: str) -> str:
        digest = hmac.new(self.key, f"{kind}:{self.normalise(kind, value)}".encode(), hashlib.sha256).hexdigest()
        return f"<{kind}:{digest[:8]}>"

    def find(self, line: str) -> list[tuple[int, int, Detector, str]]:
        """Return non-overlapping (start, end, detector, value) spans; earlier detectors win."""
        taken: list[tuple[int, int, Detector, str]] = []
        for det in self.detectors:
            for m in det.pattern.finditer(line):
                start, end = m.span(det.group)
                value = m.group(det.group)
                if det.validator and not det.validator(value):
                    continue
                if any(start < e and s < end for s, e, _, _ in taken):
                    continue
                taken.append((start, end, det, value))
        return sorted(taken, key=lambda t: t[0])

    def redact_line(self, line: str) -> str:
        spans = self.find(line)
        self.report.lines += 1
        if not spans:
            return line
        self.report.lines_changed += 1
        out, pos = [], 0
        for start, end, det, value in spans:
            out.append(line[pos:start])
            out.append(f"[{det.kind}-REDACTED]" if det.secret else self.pseudonym(det.kind, value))
            pos = end
            self.report.counts[det.kind] += 1
            self.report.unique.setdefault(det.kind, set()).add(self.normalise(det.kind, value))
        out.append(line[pos:])
        return "".join(out)

    def redact_text(self, text: str) -> str:
        return "".join(self.redact_line(line) for line in text.splitlines(keepends=True))


def format_report(name: str, report: Report) -> str:
    head = f"{name}: {report.lines} lines, {report.lines_changed} changed, {report.total} values redacted"
    rows = [f"  {k:<7} {report.counts[k]:>3} hits  {len(report.unique[k]):>3} unique"
            for k in KINDS if report.counts[k]]
    return "\n".join([head, *rows])


def resolve_key(arg: str | None) -> tuple[bytes, bool]:
    """Key from --key, then $LOG_REDACT_KEY, else a random one-off key (pseudonyms not stable)."""
    value = arg or os.environ.get("LOG_REDACT_KEY")
    if value:
        return value.encode(), True
    return secrets.token_bytes(32), False


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Redact personal data and secrets from log files.")
    ap.add_argument("file", help="log file to read, or - for stdin")
    ap.add_argument("-o", "--output", help="write the redacted log here (default: stdout)")
    ap.add_argument("--key", help="pseudonym key (or set LOG_REDACT_KEY) so tokens are stable across runs")
    ap.add_argument("--only", help=f"comma-separated subset of {','.join(KINDS)}")
    ap.add_argument("--check", action="store_true", help="do not print the log; exit 1 if anything sensitive is found")
    ap.add_argument("--json", action="store_true", help="print the report as JSON")
    args = ap.parse_args(argv)

    kinds = KINDS
    if args.only:
        kinds = tuple(k.strip().upper() for k in args.only.split(","))
        bad = [k for k in kinds if k not in KINDS]
        if bad:
            print(f"error: unknown kind(s): {', '.join(bad)}", file=sys.stderr)
            return 2
    try:
        text = sys.stdin.read() if args.file == "-" else Path(args.file).read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    key, stable = resolve_key(args.key)
    red = Redactor(key, kinds)
    redacted = red.redact_text(text)
    report_out = sys.stdout if args.check else sys.stderr
    if args.json:
        print(json.dumps(red.report.as_dict(), indent=2), file=report_out)
    else:
        print(format_report(args.file, red.report), file=report_out)
        if not stable and not args.check:
            print("  note: random key used; pass --key for pseudonyms that match across runs", file=report_out)
    if args.check:
        return 1 if red.report.total else 0
    if args.output:
        Path(args.output).write_text(redacted, encoding="utf-8")
    else:
        sys.stdout.write(redacted)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
