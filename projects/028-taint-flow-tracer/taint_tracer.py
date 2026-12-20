"""Taint Flow Tracer.

Finds places in Python code where untrusted input (``input()``, ``sys.argv``,
environment variables, ``request.*`` in web handlers) reaches a dangerous
sink (``eval``, ``os.system``, ``cursor.execute``, ``open``, ``pickle.loads``)
without passing through a sanitiser. The code is parsed with ``ast`` and
never imported or executed. Every finding comes with the full flow, e.g.
``input() L7 -> host L7 -> cmd L8 -> os.system L9``.

Usage:
    python taint_tracer.py examples/vulnerable_app.py
    python taint_tracer.py examples/ --json --taint-params
"""

from __future__ import annotations

import argparse
import ast
import json
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

SEVERITY_WEIGHT: dict[str, int] = {"CRITICAL": 40, "HIGH": 25, "MEDIUM": 10}
SEVERITY_ORDER = ("MEDIUM", "HIGH", "CRITICAL")

# Fully-qualified call name -> (rule id, kind, severity)
SINKS: dict[str, tuple[str, str, str]] = {
    "eval": ("TF001", "code-injection", "CRITICAL"),
    "exec": ("TF001", "code-injection", "CRITICAL"),
    "compile": ("TF001", "code-injection", "CRITICAL"),
    "os.system": ("TF002", "command-injection", "CRITICAL"),
    "os.popen": ("TF002", "command-injection", "CRITICAL"),
    "subprocess.getoutput": ("TF002", "command-injection", "CRITICAL"),
    "subprocess.getstatusoutput": ("TF002", "command-injection", "CRITICAL"),
    "open": ("TF004", "path-traversal", "MEDIUM"),
    "os.remove": ("TF004", "path-traversal", "MEDIUM"),
    "os.unlink": ("TF004", "path-traversal", "MEDIUM"),
    "shutil.rmtree": ("TF004", "path-traversal", "MEDIUM"),
    "flask.send_file": ("TF004", "path-traversal", "MEDIUM"),
    "pickle.loads": ("TF005", "unsafe-deserialization", "HIGH"),
    "pickle.load": ("TF005", "unsafe-deserialization", "HIGH"),
    "marshal.loads": ("TF005", "unsafe-deserialization", "HIGH"),
    "yaml.load": ("TF005", "unsafe-deserialization", "HIGH"),
}
SHELL_SINKS = {"subprocess.run", "subprocess.call", "subprocess.check_call",
               "subprocess.check_output", "subprocess.Popen"}
SQL_METHODS = {"execute", "executemany", "executescript"}
SANITIZERS = {"int", "float", "bool", "len", "shlex.quote", "html.escape", "re.escape",
              "os.path.basename", "urllib.parse.quote", "werkzeug.utils.secure_filename"}
SOURCE_CALLS = {"input", "os.getenv", "sys.stdin.read", "sys.stdin.readline"}
SOURCE_ATTRS = {"sys.argv", "os.environ", "sys.stdin"}


@dataclass(frozen=True)
class Taint:
    """Where a tainted value came from and how it travelled."""

    source: str
    steps: tuple[tuple[str, int], ...]  # (label, line), first step is the source

    def then(self, label: str, line: int) -> Taint:
        return Taint(self.source, self.steps + ((label, line),))


@dataclass
class Finding:
    rule: str
    kind: str
    severity: str
    file: str
    line: int
    function: str
    sink: str
    code: str
    flow: list[str] = field(default_factory=list)


@dataclass
class Report:
    files: int = 0
    functions: int = 0
    sinks_checked: int = 0
    findings: list[Finding] = field(default_factory=list)

    @property
    def score(self) -> int:
        return min(100, sum(SEVERITY_WEIGHT[f.severity] for f in self.findings))


def dotted(node: ast.AST) -> str | None:
    """Return ``a.b.c`` for Name/Attribute chains, else None."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


class Analyzer:
    """Intra-procedural, flow-sensitive taint analysis of one module."""

    def __init__(self, tree: ast.Module, filename: str, source: str, taint_params: bool) -> None:
        self.filename, self.lines, self.taint_params = filename, source.splitlines(), taint_params
        self.aliases: dict[str, str] = {}
        self.report = Report(files=1)
        self.func = "<module>"
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    self.aliases[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
            elif isinstance(node, ast.ImportFrom) and node.module:
                for a in node.names:
                    self.aliases[a.asname or a.name] = f"{node.module}.{a.name}"

    def qualify(self, node: ast.AST) -> str | None:
        name = dotted(node)
        if name is None:
            return None
        head, _, rest = name.partition(".")
        base = self.aliases.get(head, head)
        return f"{base}.{rest}" if rest else base

    # ---- expressions -------------------------------------------------
    def taint_of(self, node: ast.AST | None, env: dict[str, Taint]) -> Taint | None:
        if node is None:
            return None
        line = getattr(node, "lineno", 0)
        if isinstance(node, ast.Name):
            return env.get(node.id)
        if isinstance(node, ast.Attribute):
            q = self.qualify(node)
            if q and (q in SOURCE_ATTRS or q.startswith("flask.request.") or q.startswith("request.")):
                return Taint(q, ((q, line),))
            return self.taint_of(node.value, env)
        if isinstance(node, ast.Call):
            q = self.qualify(node.func)
            if q in SANITIZERS:
                return None
            if q in SOURCE_CALLS:
                return Taint(f"{q}()", ((f"{q}()", line),))
            parts = [node.func.value] if isinstance(node.func, ast.Attribute) else []
            parts += list(node.args) + [k.value for k in node.keywords]
            return self._first(parts, env)
        if isinstance(node, (ast.Compare, ast.Lambda, ast.Constant)):
            return None
        return self._first(list(ast.iter_child_nodes(node)), env)

    def _first(self, nodes: list[ast.AST], env: dict[str, Taint]) -> Taint | None:
        for child in nodes:
            t = self.taint_of(child, env)
            if t:
                return t
        return None

    # ---- sinks --------------------------------------------------------
    def check_calls(self, node: ast.AST, env: dict[str, Taint]) -> None:
        for call in (n for n in ast.walk(node) if isinstance(n, ast.Call)):
            q = self.qualify(call.func) or ""
            method = call.func.attr if isinstance(call.func, ast.Attribute) else ""
            spec: tuple[str, str, str] | None = None
            if q in SINKS:
                spec = SINKS[q]
                if q == "yaml.load" and any("Safe" in ast.unparse(k.value) for k in call.keywords):
                    spec = None
            elif q in SHELL_SINKS:
                shell = any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value
                            for k in call.keywords)
                spec = ("TF002", "command-injection", "CRITICAL") if shell else None
            elif method in SQL_METHODS:
                spec = ("TF003", "sql-injection", "HIGH")
            if spec is None:
                continue
            self.report.sinks_checked += 1
            first = call.args[0] if call.args else None
            t = self.taint_of(first, env)
            if t is None:
                continue
            sink = q if q in SINKS or q in SHELL_SINKS else f".{method}"
            flow = [f"{label} L{ln}" for label, ln in t.steps] + [f"{sink} L{call.lineno}"]
            self.report.findings.append(Finding(
                spec[0], spec[1], spec[2], self.filename, call.lineno, self.func, sink,
                self.lines[call.lineno - 1].strip(), flow))

    # ---- statements ---------------------------------------------------
    def bind(self, target: ast.AST, t: Taint | None, env: dict[str, Taint]) -> None:
        if isinstance(target, ast.Name):
            if t:
                env[target.id] = t.then(target.id, target.lineno)
            else:
                env.pop(target.id, None)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self.bind(elt, t, env)
        elif isinstance(target, ast.Starred):
            self.bind(target.value, t, env)

    def block(self, stmts: list[ast.stmt], env: dict[str, Taint]) -> None:
        for s in stmts:
            self.stmt(s, env)

    def stmt(self, s: ast.stmt, env: dict[str, Taint]) -> None:
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return  # analysed separately with a fresh environment
        if isinstance(s, (ast.If, ast.While)):
            self.check_calls(s.test, env)
            left, right = dict(env), dict(env)
            self.block(s.body, left)
            if isinstance(s, ast.While):
                self.block(s.body, left)  # second pass: taint carried around the loop
            self.block(s.orelse, right)
            env.clear()
            env.update({**right, **left})
            return
        if isinstance(s, (ast.For, ast.AsyncFor)):
            self.check_calls(s.iter, env)
            self.bind(s.target, self.taint_of(s.iter, env), env)
            for _ in range(2):
                self.block(s.body, env)
            self.block(s.orelse, env)
            return
        if isinstance(s, (ast.With, ast.AsyncWith)):
            for item in s.items:
                self.check_calls(item.context_expr, env)
                if item.optional_vars is not None:
                    self.bind(item.optional_vars, self.taint_of(item.context_expr, env), env)
            self.block(s.body, env)
            return
        if isinstance(s, ast.Try):
            self.block(s.body, env)
            for h in s.handlers:
                self.block(h.body, env)
            self.block(s.orelse, env)
            self.block(s.finalbody, env)
            return
        self.check_calls(s, env)
        if isinstance(s, ast.Assign):
            t = self.taint_of(s.value, env)
            for target in s.targets:
                self.bind(target, t, env)
        elif isinstance(s, ast.AnnAssign) and s.value is not None:
            self.bind(s.target, self.taint_of(s.value, env), env)
        elif isinstance(s, ast.AugAssign) and isinstance(s.target, ast.Name):
            t = env.get(s.target.id) or self.taint_of(s.value, env)
            self.bind(s.target, t, env)

    def run(self, tree: ast.Module) -> Report:
        self.block(tree.body, {})
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.func = node.name
                self.report.functions += 1
                env: dict[str, Taint] = {}
                if self.taint_params:
                    for a in node.args.args + node.args.kwonlyargs:
                        if a.arg not in ("self", "cls"):
                            env[a.arg] = Taint(f"param {a.arg}", ((f"param {a.arg}", node.lineno),))
                self.block(node.body, env)
        return self.report


def analyze_source(source: str, filename: str = "<string>", taint_params: bool = False) -> Report:
    tree = ast.parse(source, filename=filename)
    return Analyzer(tree, filename, source, taint_params).run(tree)


def analyze_paths(paths: list[Path], taint_params: bool = False) -> Report:
    total = Report()
    files = [p for path in paths for p in (sorted(path.rglob("*.py")) if path.is_dir() else [path])]
    for f in files:
        r = analyze_source(f.read_text(encoding="utf-8"), str(f), taint_params)
        total.files += 1
        total.functions += r.functions
        total.sinks_checked += r.sinks_checked
        total.findings += r.findings
    order = {s: i for i, s in enumerate(reversed(SEVERITY_ORDER))}
    total.findings.sort(key=lambda f: (order[f.severity], f.file, f.line))
    return total


def render(report: Report) -> str:
    out = [f"Taint flow trace: {report.files} file(s), {report.functions} functions, "
           f"{report.sinks_checked} sink calls checked", ""]
    for f in report.findings:
        out.append(f"{f.severity:<8} {f.rule} {f.kind:<22} {Path(f.file).name}:{f.line} in {f.function}()")
        out.append(f"    {f.code}")
        out.append(f"    flow: {' -> '.join(f.flow)}")
    clean = report.sinks_checked - len(report.findings)
    out += ["", f"Tainted sinks: {len(report.findings)}   Clean sinks: {clean}",
            f"Risk score: {report.score}/100"]
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Trace untrusted input to dangerous sinks in Python code.")
    ap.add_argument("paths", nargs="+", type=Path, help="Python files or directories")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--taint-params", action="store_true", help="treat every function parameter as untrusted")
    ap.add_argument("--fail-on", choices=[s.lower() for s in SEVERITY_ORDER], default="medium",
                    help="lowest severity that makes the exit code 1 (default: medium)")
    args = ap.parse_args(argv)
    try:
        report = analyze_paths(args.paths, args.taint_params)
    except (OSError, SyntaxError, UnicodeDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps({"files": report.files, "functions": report.functions,
                          "sinks_checked": report.sinks_checked, "score": report.score,
                          "findings": [asdict(f) for f in report.findings]}, indent=2))
    else:
        print(render(report))
    threshold = SEVERITY_ORDER.index(args.fail_on.upper())
    return int(any(SEVERITY_ORDER.index(f.severity) >= threshold for f in report.findings))


if __name__ == "__main__":
    sys.exit(main())
