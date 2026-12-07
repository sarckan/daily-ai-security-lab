"""Import Cycle Detector.

Parses every ``.py`` file of a Python package with :mod:`ast` (the code is
never imported or executed), resolves absolute and relative imports to
modules inside the package, and finds import cycles with Tarjan's strongly
connected components algorithm. Each cycle is reported as a shortest
concrete path with the ``file:line`` of every edge.

Imports inside a function body or an ``if TYPE_CHECKING:`` block are
*deferred*: they do not run while the module is being imported, so a cycle
that needs one of them cannot raise ``ImportError`` at import time. Those
cycles are reported separately. Only *hard* (top-level) cycles fail the run.
"""
from __future__ import annotations

import argparse
import ast
import json
import sys
from collections import deque
from dataclasses import asdict, dataclass, field
from pathlib import Path


@dataclass
class Edge:
    src: str
    dst: str
    file: str
    line: int
    deferred: str = ""  # "" (top level), "function" or "TYPE_CHECKING"


@dataclass
class Cycle:
    kind: str  # "hard" or "deferred"
    members: list[str]
    path: list[Edge]


@dataclass
class Report:
    package: str
    modules: list[str]
    edges: list[Edge]
    cycles: list[Cycle] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def hard(self) -> list[Cycle]:
        return [c for c in self.cycles if c.kind == "hard"]

    @property
    def deferred(self) -> list[Cycle]:
        return [c for c in self.cycles if c.kind == "deferred"]


def module_name(root: Path, file: Path, prefix: str) -> str:
    """Dotted module name of ``file``; ``__init__.py`` names its package."""
    parts = list(file.relative_to(root).with_suffix("").parts)
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(p for p in [prefix, *parts] if p)


def is_type_checking(test: ast.expr) -> bool:
    """True for ``TYPE_CHECKING`` and ``typing.TYPE_CHECKING`` guards."""
    return (isinstance(test, ast.Name) and test.id == "TYPE_CHECKING") or (
        isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING")


def collect_imports(tree: ast.AST) -> list[tuple[ast.Import | ast.ImportFrom, str]]:
    """Every import statement with its context: "", "function" or "TYPE_CHECKING"."""
    found: list[tuple[ast.Import | ast.ImportFrom, str]] = []

    def visit(node: ast.AST, ctx: str) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.Import, ast.ImportFrom)):
                found.append((child, ctx))
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                visit(child, ctx or "function")
            elif isinstance(child, ast.If) and is_type_checking(child.test):
                for stmt in child.body:
                    visit(ast.Module(body=[stmt], type_ignores=[]), ctx or "TYPE_CHECKING")
                for stmt in child.orelse:
                    visit(ast.Module(body=[stmt], type_ignores=[]), ctx)
            else:
                visit(child, ctx)

    visit(tree, "")
    return found


def resolve(name: str, modules: set[str]) -> str | None:
    """Longest prefix of ``name`` that is a module of the package."""
    parts = name.split(".")
    for i in range(len(parts), 0, -1):
        if (cand := ".".join(parts[:i])) in modules:
            return cand
    return None


def targets(node: ast.Import | ast.ImportFrom, current: str, is_pkg: bool,
            modules: set[str]) -> list[str]:
    """Package modules that one import statement loads."""
    if isinstance(node, ast.Import):
        return [m for a in node.names if (m := resolve(a.name, modules))]
    if node.level:
        base = current.split(".") if is_pkg else current.split(".")[:-1]
        if node.level - 1 > len(base):
            return []  # climbs above the scanned root
        base = base[: len(base) - (node.level - 1)]
        base_name = ".".join(base + ([node.module] if node.module else []))
    else:
        base_name = node.module or ""
    out: list[str] = []
    for alias in node.names:
        sub = f"{base_name}.{alias.name}" if base_name else alias.name
        if sub in modules:  # from pkg import submodule
            out.append(sub)
        elif m := resolve(base_name, modules):
            out.append(m)
    return out


def build_graph(root: Path) -> Report:
    """Parse the package under ``root`` into modules and import edges."""
    prefix = root.name if (root / "__init__.py").exists() else ""
    files = sorted(p for p in root.rglob("*.py") if "__pycache__" not in p.parts)
    names = {module_name(root, f, prefix): f for f in files}
    report = Report(prefix or root.name, sorted(names), [])
    seen: set[tuple[str, str, str]] = set()
    for mod, file in sorted(names.items()):
        rel = file.relative_to(root).as_posix()
        try:
            tree = ast.parse(file.read_text(encoding="utf-8"), filename=rel)
        except (SyntaxError, UnicodeDecodeError) as exc:
            report.errors.append(f"{rel}: {exc.__class__.__name__}")
            continue
        for node, ctx in collect_imports(tree):
            for dst in targets(node, mod, file.name == "__init__.py", set(names)):
                if dst != mod and (mod, dst, ctx) not in seen:
                    seen.add((mod, dst, ctx))
                    report.edges.append(Edge(mod, dst, rel, node.lineno, ctx))
    return report


def tarjan(nodes: list[str], adj: dict[str, list[str]]) -> list[list[str]]:
    """Strongly connected components (Tarjan, 1972) with more than one node."""
    index: dict[str, int] = {}
    low: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    sccs: list[list[str]] = []

    def strongconnect(v: str) -> None:
        index[v] = low[v] = len(index)
        stack.append(v)
        on_stack.add(v)
        for w in adj.get(v, []):
            if w not in index:
                strongconnect(w)
                low[v] = min(low[v], low[w])
            elif w in on_stack:
                low[v] = min(low[v], index[w])
        if low[v] == index[v]:
            comp = []
            while True:
                w = stack.pop()
                on_stack.discard(w)
                comp.append(w)
                if w == v:
                    break
            if len(comp) > 1:
                sccs.append(sorted(comp))

    sys.setrecursionlimit(max(1000, 4 * len(nodes) + 100))
    for v in nodes:
        if v not in index:
            strongconnect(v)
    return sorted(sccs)


def bfs_path(start: str, goal: str, adj: dict[str, list[str]], allowed: set[str]) -> list[str] | None:
    """Shortest node path start -> goal inside ``allowed``."""
    prev: dict[str, str | None] = {start: None}
    queue = deque([start])
    while queue:
        v = queue.popleft()
        if v == goal:
            path = [v]
            while (p := prev[path[-1]]) is not None:
                path.append(p)
            return path[::-1]
        for w in adj.get(v, []):
            if w in allowed and w not in prev:
                prev[w] = v
                queue.append(w)
    return None


def find_cycles(report: Report) -> None:
    """Fill ``report.cycles`` with one shortest cycle per hard / deferred SCC."""
    first: dict[tuple[str, str], Edge] = {}
    for e in sorted(report.edges, key=lambda e: bool(e.deferred)):
        first.setdefault((e.src, e.dst), e)  # prefer the top-level edge
    hard_adj: dict[str, list[str]] = {}
    all_adj: dict[str, list[str]] = {}
    for (s, d), e in sorted(first.items()):
        all_adj.setdefault(s, []).append(d)
        if not e.deferred:
            hard_adj.setdefault(s, []).append(d)
    hard_sccs = tarjan(report.modules, hard_adj)
    for scc in hard_sccs:
        best: list[str] | None = None
        for (s, d), e in sorted(first.items()):
            if s in scc and d in scc and not e.deferred:
                back = bfs_path(d, s, hard_adj, set(scc))
                if back and (best is None or len(back) + 1 < len(best)):
                    best = [s, *back]
        assert best is not None
        path = [first[(a, b)] for a, b in zip(best, best[1:])]
        report.cycles.append(Cycle("hard", scc, path))
    for scc in tarjan(report.modules, all_adj):
        if scc in hard_sccs:
            continue
        best = None
        for (s, d), e in sorted(first.items()):
            if s in scc and d in scc and e.deferred:  # cycle must use a deferred edge
                back = bfs_path(d, s, all_adj, set(scc))
                if back and (best is None or len(back) + 1 < len(best)):
                    best = [s, *back]
        if best:
            path = [first[(a, b)] for a, b in zip(best, best[1:])]
            report.cycles.append(Cycle("deferred", scc, path))


def analyse(root: Path) -> Report:
    report = build_graph(root)
    find_cycles(report)
    return report


def fan(report: Report) -> tuple[tuple[str, int], tuple[str, int]]:
    """(module, count) with the highest fan-out and fan-in."""
    pairs = {(e.src, e.dst) for e in report.edges}
    out = {m: sum(1 for s, _ in pairs if s == m) for m in report.modules}
    inn = {m: sum(1 for _, d in pairs if d == m) for m in report.modules}
    pick = lambda c: max(sorted(c.items()), key=lambda kv: kv[1], default=("-", 0))  # noqa: E731
    return pick(out), pick(inn)


def format_text(report: Report) -> str:
    pairs = {(e.src, e.dst) for e in report.edges}
    n_top = len({(e.src, e.dst) for e in report.edges if not e.deferred})
    lines = [f"Scanned package {report.package}: {len(report.modules)} modules, "
             f"{len(pairs)} import edges ({len(pairs) - n_top} deferred)"]
    for err in report.errors:
        lines.append(f"  skipped {err}")
    for kind, cycles, note in (("HARD", report.hard, "breaks at import time"),
                               ("DEFERRED", report.deferred, "safe at import, still coupled")):
        for i, c in enumerate(cycles, 1):
            lines.append(f"{kind} CYCLE {i} ({len(c.members)} modules): {note}")
            w = max(len(e.src) for e in c.path)
            v = max(len(e.dst) for e in c.path)
            for e in c.path:
                tag = f"  [{e.deferred}]" if e.deferred else ""
                lines.append(f"  {e.src:<{w}} -> {e.dst:<{v}}  {e.file}:{e.line}{tag}")
    (fo, no), (fi, ni) = fan(report)
    lines.append(f"Max fan-out: {fo} ({no})  max fan-in: {fi} ({ni})")
    verdict = "FAIL" if report.hard else "PASS"
    nh, nd = len(report.hard), len(report.deferred)
    lines.append(f"Verdict: {verdict}  ({nh} hard cycle{'s' * (nh != 1)}, "
                 f"{nd} deferred cycle{'s' * (nd != 1)})")
    return "\n".join(lines)


def format_dot(report: Report) -> str:
    """Graphviz DOT: hard-cycle edges red, deferred edges dashed."""
    hard = {(e.src, e.dst) for c in report.hard for e in c.path}
    out = [f'digraph "{report.package}" {{', "  rankdir=LR;", "  node [shape=box];"]
    out += [f'  "{m}";' for m in report.modules]
    done: set[tuple[str, str]] = set()
    for e in sorted(report.edges, key=lambda e: bool(e.deferred)):
        if (e.src, e.dst) in done:
            continue
        done.add((e.src, e.dst))
        attrs = ['color="red"', "penwidth=2"] if (e.src, e.dst) in hard else []
        if e.deferred:
            attrs.append("style=dashed")
        attr = f" [{', '.join(attrs)}]" if attrs else ""
        out.append(f'  "{e.src}" -> "{e.dst}"{attr};')
    return "\n".join(out + ["}"])


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Find import cycles in a Python package without importing it.")
    ap.add_argument("package", type=Path, help="package directory to scan")
    ap.add_argument("--json", action="store_true", help="print JSON instead of text")
    ap.add_argument("--dot", action="store_true", help="print the import graph as Graphviz DOT")
    args = ap.parse_args(argv)
    if not args.package.is_dir():
        print(f"error: {args.package} is not a directory", file=sys.stderr)
        return 2
    report = analyse(args.package.resolve())
    if args.json:
        data = asdict(report)
        (fo, no), (fi, ni) = fan(report)
        data["stats"] = {"modules": len(report.modules), "edges": len(report.edges),
                         "max_fan_out": [fo, no], "max_fan_in": [fi, ni]}
        print(json.dumps(data, indent=2))
    elif args.dot:
        print(format_dot(report))
    else:
        print(format_text(report))
    return 1 if report.hard else 0


if __name__ == "__main__":
    sys.exit(main())
