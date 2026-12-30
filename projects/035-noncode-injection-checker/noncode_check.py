"""noncode-check: does untrusted input stay inside a closed value?

A structural SQL injection checker for string templates. A slot is SAFE when,
for every adversarial probe, the characters it contributes land inside exactly
one literal token (a string or a number) and every other token of the query is
unchanged. Otherwise the slot is INJECTABLE and the probe plus the token diff
are reported as a witness.

This follows the semantic definition of code injection by Ray & Ligatti
(POPL 2012): untrusted input may only ever contribute closed values.
Everything runs locally on template strings; nothing connects to a database.
"""
from __future__ import annotations

import argparse
import difflib
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

KEYWORDS = frozenset(
    "SELECT FROM WHERE AND OR NOT ORDER BY GROUP HAVING LIMIT OFFSET INSERT INTO VALUES "
    "UPDATE SET DELETE DROP TABLE UNION ALL AS ON JOIN LEFT RIGHT INNER LIKE IN IS NULL "
    "ASC DESC CREATE ALTER EXEC".split()
)
LITERALS = ("STRING", "NUMBER")
OPERATORS = ("<=", ">=", "<>", "!=", "||", "=", "<", ">", "+", "-", "*", "/", "%")
PUNCT = "(),;."
DIALECTS = ("standard", "backslash")


@dataclass(frozen=True)
class Token:
    kind: str  # KEYWORD IDENT STRING NUMBER OP PUNCT COMMENT ERROR
    text: str
    start: int
    end: int


def tokenize(sql: str, dialect: str = "standard") -> list[Token]:
    """Split SQL into tokens. Whitespace is dropped, comments are kept."""
    toks: list[Token] = []
    i, n = 0, len(sql)
    while i < n:
        c = sql[i]
        if c.isspace():
            i += 1
            continue
        j = i
        if sql.startswith("--", i):
            j = sql.find("\n", i)
            j = n if j == -1 else j
            kind = "COMMENT"
        elif sql.startswith("/*", i):
            j = sql.find("*/", i + 2)
            kind, j = ("ERROR", n) if j == -1 else ("COMMENT", j + 2)
        elif c == "'":
            j, kind = i + 1, "ERROR"  # unterminated until proven otherwise
            while j < n:
                if dialect == "backslash" and sql[j] == "\\":
                    j += 2
                elif sql[j] == "'":
                    if sql.startswith("''", j):
                        j += 2
                    else:
                        j, kind = j + 1, "STRING"
                        break
                else:
                    j += 1
            j = min(j, n)
        elif c.isdigit() or (c == "-" and i + 1 < n and sql[i + 1].isdigit()
                             and (not toks or toks[-1].kind in ("OP", "KEYWORD", "PUNCT"))):
            m = re.compile(r"-?\d+(\.\d+)?").match(sql, i)
            assert m is not None
            j, kind = m.end(), "NUMBER"
        elif c.isalpha() or c == "_":
            m = re.compile(r"[A-Za-z_][A-Za-z0-9_]*").match(sql, i)
            assert m is not None
            j = m.end()
            kind = "KEYWORD" if sql[i:j].upper() in KEYWORDS else "IDENT"
        elif c == '"':
            j = sql.find('"', i + 1)
            kind, j = ("ERROR", n) if j == -1 else ("IDENT", j + 1)
        elif op := next((o for o in OPERATORS if sql.startswith(o, i)), None):
            j, kind = i + len(op), "OP"
        elif c in PUNCT:
            j, kind = i + 1, "PUNCT"
        else:
            j, kind = i + 1, "ERROR"
        text = sql[i:j].upper() if kind == "KEYWORD" else sql[i:j]
        toks.append(Token(kind, text, i, j))
        i = j
    return toks


class Rejected(ValueError):
    """Raised by a filler that refuses a value (the probe never reaches SQL)."""


Filler = Callable[[str], str]


def _int_cast(v: str) -> str:
    try:
        return str(int(v.strip()))
    except ValueError as exc:
        raise Rejected(v) from exc


def make_filler(spec: str) -> Filler:
    """Build a filling function from its name, e.g. 'quote_escape' or 'allowlist:name,age'."""
    name, _, arg = spec.partition(":")
    if name == "allowlist":
        allowed = [a.strip() for a in arg.split(",") if a.strip()]
        if not allowed:
            raise ValueError("allowlist needs values, e.g. allowlist:name,age")

        def allow(v: str) -> str:
            if v not in allowed:
                raise Rejected(v)
            return v
        return allow
    simple: dict[str, Filler] = {
        "raw": lambda v: v,
        "quote_escape": lambda v: v.replace("'", "''"),
        "int_cast": _int_cast,
        "backslash_escape": lambda v: v.replace("\\", "\\\\").replace("'", "\\'"),
        "broken_backslash": lambda v: v.replace("'", "\\'"),  # forgets to escape '\'
    }
    if name not in simple:
        raise ValueError(f"unknown filler {spec!r}; use one of {sorted(simple) + ['allowlist:a,b']}")
    return simple[name]


PROBES: tuple[str, ...] = (
    "1 OR 1=1",
    "' OR '1'='1",
    "x' --",
    "x'; DROP TABLE users; --",
    "1; DELETE FROM users",
    "1 --",
    "x/**/OR/**/1=1",
    "\\' OR 1=1 --",
    "x\\",
    "1) OR (1=1",
)
BENIGN = ("1", "x")
SLOT_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")


@dataclass
class SlotResult:
    slot: str
    filler: str
    verdict: str  # SAFE | INJECTABLE
    probes: int
    blocked: int
    escaped: int = 0
    witness: str | None = None
    filled: str | None = None
    diff: list[str] = field(default_factory=list)


def fill(template: str, values: dict[str, str], target: str) -> tuple[str, int, int]:
    """Fill every slot; return the query and the span of the target slot's value."""
    out, pos, span = [], 0, (0, 0)
    for m in SLOT_RE.finditer(template):
        out.append(template[pos:m.start()])
        start = sum(map(len, out))
        out.append(values[m.group(1)])
        if m.group(1) == target:
            span = (start, start + len(values[m.group(1)]))
        pos = m.end()
    out.append(template[pos:])
    return "".join(out), span[0], span[1]


def contained(probe_toks: list[Token], benign_toks: list[Token], s: int, e: int) -> bool:
    """True if [s, e) sits inside one literal and all other tokens are unchanged."""
    if [t.kind for t in probe_toks] != [t.kind for t in benign_toks]:
        return False
    cover = [k for k, t in enumerate(probe_toks)
             if (t.start < e and t.end > s) or (s == e and t.start < s < t.end)]
    if len(cover) != 1:
        return False
    k = cover[0]
    t = probe_toks[k]
    if t.kind not in LITERALS or not (t.start <= s and e <= t.end):
        return False
    return all(p.text == b.text for i, (p, b) in enumerate(zip(probe_toks, benign_toks)) if i != k)


def token_diff(benign: list[Token], probe: list[Token]) -> list[str]:
    a = [f"{t.kind}:{t.text}" for t in benign]
    b = [f"{t.kind}:{t.text}" for t in probe]
    out: list[str] = []
    for op, i1, i2, j1, j2 in difflib.SequenceMatcher(a=a, b=b, autojunk=False).get_opcodes():
        if op != "equal":
            out += [f"- {x}" for x in a[i1:i2]] + [f"+ {x}" for x in b[j1:j2]]
    return out


def check(template: str, fillers: dict[str, str], dialect: str = "standard",
          probes: tuple[str, ...] = PROBES) -> list[SlotResult]:
    slots = list(dict.fromkeys(SLOT_RE.findall(template)))
    missing = [s for s in slots if s not in fillers]
    if not slots or missing:
        raise ValueError("no slots in template" if not slots else f"no filler for slot(s): {missing}")
    fns = {s: make_filler(fillers[s]) for s in slots}
    benign: dict[str, str] = {}
    for s in slots:
        allowed = fillers[s].partition(":")[2].split(",") if fillers[s].startswith("allowlist") else []
        for cand in [a.strip() for a in allowed] + list(BENIGN):
            try:
                benign[s] = fns[s](cand)
                break
            except Rejected:
                continue
    results = []
    for s in slots:
        q0, s0, e0 = fill(template, benign, s)
        base = tokenize(q0, dialect)
        res = SlotResult(s, fillers[s], "SAFE", len(probes), 0)
        for p in probes:
            try:
                value = fns[s](p)
            except Rejected:
                res.blocked += 1
                continue
            q, a, b = fill(template, {**benign, s: value}, s)
            toks = tokenize(q, dialect)
            if contained(toks, base, a, b):
                continue
            res.escaped += 1
            if res.verdict == "SAFE":
                res.verdict, res.witness, res.filled = "INJECTABLE", p, q
                res.diff = token_diff(base, toks)
        results.append(res)
    return results


def parse_spec(text: str) -> tuple[str, dict[str, str], str]:
    """Spec format: 'template: ...', optional 'dialect: ...', then 'slot = filler' lines."""
    template, dialect, fillers = "", "standard", {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("template:"):
            template = line.partition(":")[2].strip()
        elif line.startswith("dialect:"):
            dialect = line.partition(":")[2].strip()
        elif "=" in line:
            k, _, v = line.partition("=")
            fillers[k.strip()] = v.strip()
    if not template or dialect not in DIALECTS:
        raise ValueError("spec needs a 'template:' line and dialect standard|backslash")
    return template, fillers, dialect


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Structural SQL injection checker for templates.")
    ap.add_argument("spec", nargs="?", help="spec file (template, dialect, slot = filler)")
    ap.add_argument("--template", help="template instead of a spec file, slots as {name}")
    ap.add_argument("--slot", action="append", default=[], metavar="NAME=FILLER")
    ap.add_argument("--dialect", choices=DIALECTS, default=None)
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    args = ap.parse_args(argv)
    try:
        if args.spec:
            template, fillers, dialect = parse_spec(Path(args.spec).read_text(encoding="utf-8"))
        elif args.template:
            template, dialect = args.template, "standard"
            fillers = dict(s.split("=", 1) for s in args.slot)
        else:
            ap.error("give a spec file or --template")
        fillers.update(dict(s.split("=", 1) for s in args.slot) if args.spec else {})
        dialect = args.dialect or dialect
        results = check(template, fillers, dialect)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    bad = [r for r in results if r.verdict == "INJECTABLE"]
    if args.json:
        print(json.dumps([r.__dict__ for r in results], indent=2))
    else:
        print(f"template: {template}")
        print(f"dialect: {dialect}, probes per slot: {len(PROBES)}")
        for r in results:
            print(f"  {r.verdict:<10} {{{r.slot}}} via {r.filler} ({r.escaped}/{r.probes} probes escaped, {r.blocked} rejected)")
            if r.witness is not None:
                print(f"    witness: {r.witness}")
                print(f"    query:   {r.filled}")
                print(f"    tokens:  {' '.join(r.diff[:6])}{' ...' if len(r.diff) > 6 else ''}")
        print(f"{len(bad)}/{len(results)} slots INJECTABLE")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
