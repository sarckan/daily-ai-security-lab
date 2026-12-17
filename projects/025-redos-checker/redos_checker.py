"""ReDoS checker: find regexes in Python code that can backtrack catastrophically.

Every ``re.*`` pattern is turned into a position automaton (one state per character
matcher) whose edges count *in how many ways* the engine can take them. Then:

* EXPONENTIAL: some state can return to itself on one word along two different routes.
* POLYNOMIAL: one word loops on state p, leads from p to q, and also loops on state q.

Both are graph searches, and the word they find is the string that triggers the slowdown.
The audited code is never imported or run.
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from collections import Counter
from collections.abc import Iterator
from dataclasses import asdict, dataclass
from pathlib import Path

from automaton import Automaton, BudgetExceeded

PROBE_PATHS = 5_000  # size limit for the short input used to confirm that a match fails
SUFFIXES = ("!", "", "\n!", "\n!\n!", "\x00", "a", "0", " ")  # endings tried to force a failed match
FUNCTIONS = {"compile", "match", "fullmatch", "search", "sub", "subn", "split", "findall", "finditer"}
FLAGS_POSITION = {"compile": 1, "sub": 4, "subn": 4, "split": 3}  # default: 2
SEVERITY = {"OK": 0, "UNKNOWN": 1, "POLYNOMIAL": 1, "EXPONENTIAL": 2}


@dataclass
class Result:
    """Verdict for one pattern; the attack string is prefix + pump * n + suffix."""

    pattern: str
    verdict: str
    prefix: str = ""
    pump: str = ""
    suffix: str = ""
    paths: tuple[int, ...] = ()  # ways to read the input after 10, 20 and 30 pumps
    file: str = ""
    line: int = 0
    note: str = ""


def analyse(pattern: str, flags: int = 0, function: str = "search") -> Result:
    """Classify one pattern as OK, POLYNOMIAL, EXPONENTIAL or UNKNOWN."""
    compiled = re.compile(pattern, flags)
    # Even for search(), the attempt at the first position must fail before the next one starts.
    attempt = compiled.fullmatch if function == "fullmatch" else compiled.match
    automaton = Automaton(pattern, flags)
    worst = Result(pattern, "OK")
    try:
        for verdict, search in (("EXPONENTIAL", automaton.exponential), ("POLYNOMIAL", automaton.polynomial)):
            for state, pump in search():
                prefix = automaton.prefix(state) or ""
                paths = tuple(automaton.count_paths(prefix + pump * n) for n in (10, 20, 30))
                if worst.paths and paths[-1] <= worst.paths[-1]:
                    continue
                # Backtracking only explodes when the match fails: find an ending that forces it,
                # on an input short enough that this probe itself stays cheap.
                repeats = next(n for n in range(8, 0, -1)
                               if n == 1 or automaton.count_paths(prefix + pump * n) <= PROBE_PATHS)
                for suffix in SUFFIXES:
                    if attempt(prefix + pump * repeats + suffix) is None:
                        worst = Result(pattern, verdict, prefix, pump, suffix, paths)
                        break
            if worst.pump:
                break
    except BudgetExceeded:
        if not worst.pump:
            return Result(pattern, "UNKNOWN", note="automaton too large to analyse")
    return worst


def _flag_value(node: ast.expr | None) -> int:
    """Evaluate ``re.I | re.X`` style flag expressions without running code."""
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return _flag_value(node.left) | _flag_value(node.right)
    name = node.attr if isinstance(node, ast.Attribute) else getattr(node, "id", "")
    return int(re.RegexFlag.__members__.get(name, 0))


def extract(source: str) -> Iterator[tuple[int, str, int, str]]:
    """Yield (line, pattern, flags, function) for every re call with a literal str pattern."""
    tree = ast.parse(source)
    modules: set[str] = set()
    names: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules |= {a.asname or a.name for a in node.names if a.name == "re"}
        elif isinstance(node, ast.ImportFrom) and node.module == "re":
            names |= {a.asname or a.name: a.name for a in node.names}
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
    for call in sorted(calls, key=lambda n: (n.lineno, n.col_offset)):
        func = call.func
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id in modules:
            function = func.attr
        else:
            function = names.get(getattr(func, "id", ""), "")
        keywords = {k.arg: k.value for k in call.keywords}
        pattern = call.args[0] if call.args else keywords.get("pattern")
        if function in FUNCTIONS and isinstance(pattern, ast.Constant) and isinstance(pattern.value, str):
            position = FLAGS_POSITION.get(function, 2)
            flags = call.args[position] if len(call.args) > position else keywords.get("flags")
            yield call.lineno, pattern.value, _flag_value(flags), function


def check_file(path: Path) -> list[Result]:
    """Analyse every literal pattern in one Python file."""
    try:
        found = list(extract(path.read_text(encoding="utf-8")))
    except (SyntaxError, ValueError) as error:
        return [Result("", "UNKNOWN", file=path.name, note=f"cannot parse file: {error}")]
    results = []
    for line, pattern, flags, function in found:
        try:
            result = analyse(pattern, flags, function)
        except (re.error, OverflowError, RecursionError) as error:
            result = Result(pattern, "UNKNOWN", note=f"cannot analyse: {error}")
        result.file, result.line = path.name, line
        results.append(result)
    return results


def render(results: list[Result]) -> str:
    """Human-readable report."""
    lines = []
    for r in results:
        where = f"{r.file}:{r.line}  " if r.file else ""
        lines.append(f"{r.verdict:<11}  {where}{r.pattern}")
        if r.pump:
            attack = " + ".join([repr(r.prefix)] * bool(r.prefix) + [f"{r.pump!r}*n"] + [repr(r.suffix)] * bool(r.suffix))
            lines.append(f"             input: {attack}")
            lines.append("             paths: " + "  ".join(f"n={n}: {c:,}" for n, c in zip((10, 20, 30), r.paths)))
        elif r.note:
            lines.append(f"             {r.note}")
    count = Counter(r.verdict for r in results)
    summary = ", ".join(f"{count[v]} {v.lower()}" for v in ("EXPONENTIAL", "POLYNOMIAL", "UNKNOWN", "OK") if count[v])
    return "\n".join([*lines, f"Checked {len(results)} patterns: {summary or 'nothing found'}"])


def main(argv: list[str] | None = None) -> int:
    """CLI entry point; returns the exit code."""
    parser = argparse.ArgumentParser(description="Find regexes that can backtrack catastrophically.")
    parser.add_argument("paths", nargs="*", type=Path, help="Python files or folders")
    parser.add_argument("--pattern", action="append", default=[], help="check a single regex")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args(argv)
    if not args.paths and not args.pattern:
        parser.error("give a path or --pattern")
    try:
        results = [analyse(p) for p in args.pattern]
        for path in args.paths:
            for file in sorted(path.rglob("*.py")) if path.is_dir() else [path]:
                results += check_file(file)
    except (OSError, re.error) as error:
        print(f"error: {error}", file=sys.stderr)
        return 3
    print(json.dumps([asdict(r) for r in results], indent=2) if args.json else render(results))
    return max((SEVERITY[r.verdict] for r in results), default=0)


if __name__ == "__main__":
    sys.stdout.reconfigure(errors="backslashreplace")  # patterns may hold lone surrogates
    sys.exit(main())
