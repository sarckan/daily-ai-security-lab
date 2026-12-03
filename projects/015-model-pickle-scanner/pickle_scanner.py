#!/usr/bin/env python3
"""Model Pickle Scanner: check pickled ML model files for code execution without loading them.

`pickle.load()` (and `torch.load()` on older formats) can import any Python
callable and call it, so a downloaded model file can run `os.system` the moment
you open it. This tool never unpickles anything. It walks the opcode stream with
`pickletools.genops`, emulates the pickle stack just enough to recover every
imported `module.name` (GLOBAL, STACK_GLOBAL, INST, OBJ), and classifies each
import against a denylist of dangerous callables and an allowlist of names that
normal model checkpoints use. PyTorch zip checkpoints (.pt / .pth) are opened
with `zipfile` and every embedded .pkl is scanned.

Standard library only, Python 3.11+.
"""

from __future__ import annotations

import argparse
import io
import json
import pickletools
import struct
import sys
import tempfile
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path

CRITICAL_POINTS = 70
WARNING_POINTS = 15

# Whole modules whose callables give shell, file, network or import access.
DANGEROUS_MODULES: dict[str, str] = {
    "os": "runs shell commands / touches files",
    "posix": "runs shell commands / touches files",
    "nt": "runs shell commands / touches files",
    "subprocess": "spawns processes",
    "pty": "spawns a shell",
    "sys": "interpreter internals",
    "socket": "opens network connections",
    "shutil": "copies / deletes files",
    "runpy": "executes Python modules",
    "importlib": "imports arbitrary code",
    "ctypes": "calls native code",
    "pickle": "nested unpickling",
    "marshal": "loads raw bytecode",
    "code": "interactive interpreter",
    "webbrowser": "opens URLs",
    "urllib": "network access",
    "requests": "network access",
    "http": "network access",
    "multiprocessing": "spawns processes",
    "asyncio": "spawns processes / sockets",
}
# Dangerous names inside otherwise harmless modules.
DANGEROUS_NAMES: dict[tuple[str, str], str] = {
    **{(m, n): "evaluates / imports arbitrary code" for m in ("builtins", "__builtin__")
       for n in ("eval", "exec", "compile", "__import__", "breakpoint")},
    **{(m, n): "reaches arbitrary attributes" for m in ("builtins", "__builtin__")
       for n in ("getattr", "setattr", "delattr", "globals", "vars")},
    **{(m, "open"): "opens files" for m in ("builtins", "__builtin__", "io", "_io")},
    ("operator", "attrgetter"): "reaches arbitrary attributes",
    ("operator", "methodcaller"): "calls arbitrary methods",
}
SAFE_NAMES: set[tuple[str, str]] = {
    ("collections", "OrderedDict"), ("collections", "defaultdict"), ("_codecs", "encode"),
    ("copyreg", "_reconstructor"), ("torch._utils", "_rebuild_tensor_v2"),
    ("torch._utils", "_rebuild_parameter"), ("torch", "Size"), ("torch", "device"),
    ("numpy", "dtype"), ("numpy", "ndarray"), ("numpy.core.multiarray", "_reconstruct"),
    ("numpy.core.multiarray", "scalar"), ("numpy._core.multiarray", "_reconstruct"),
    ("numpy._core.multiarray", "scalar"),
    *{("builtins", n) for n in ("set", "frozenset", "dict", "list", "tuple", "bytearray",
                                "bytes", "complex", "slice", "range", "int", "float",
                                "str", "bool", "object")},
}
PICKLE_SUFFIXES = (".pkl", ".pickle")
_MARK = object()  # stack sentinel for MARK


@dataclass
class Finding:
    severity: str  # CRITICAL or WARNING
    offset: int
    member: str
    message: str


@dataclass
class Report:
    path: str
    imports: list[str] = field(default_factory=list)
    calls: int = 0
    findings: list[Finding] = field(default_factory=list)

    @property
    def score(self) -> int:
        pts = sum(CRITICAL_POINTS if f.severity == "CRITICAL" else WARNING_POINTS
                  for f in self.findings)
        return min(100, pts)

    @property
    def verdict(self) -> str:
        sev = {f.severity for f in self.findings}
        return "DANGEROUS" if "CRITICAL" in sev else "SUSPICIOUS" if sev else "SAFE"


def classify(module: str, name: str) -> tuple[str, str] | None:
    """Return (severity, reason) for an imported global, or None if it is allowlisted."""
    if (module, name) in DANGEROUS_NAMES:
        return "CRITICAL", DANGEROUS_NAMES[(module, name)]
    root = module.split(".")[0]
    if root in DANGEROUS_MODULES:
        return "CRITICAL", DANGEROUS_MODULES[root]
    if (module, name) in SAFE_NAMES or (root == "torch" and name.endswith("Storage")):
        return None
    return "WARNING", "not on the model allowlist"


def _scan_one_pickle(stream: io.BytesIO, member: str, report: Report) -> None:
    """Emulate the stack for one pickle (up to STOP) and record every import."""
    stack: list[object] = []
    memo: dict[int, object] = {}

    def pop() -> object:
        if not stack:
            raise ValueError("stack underflow")
        return stack.pop()

    for op, arg, pos in pickletools.genops(stream):
        found: tuple[str, str] | None = None
        before, after = op.stack_before, op.stack_after
        if pickletools.markobject in before:  # pop to MARK, then the items below it
            popped = []
            while pop() is not _MARK:
                pass
            for _ in range(before.index(pickletools.markobject)):
                pop()
        else:
            popped = [pop() for _ in before][::-1]
        if op.name == "MARK":
            stack.append(_MARK)
            continue
        if op.name in ("GLOBAL", "INST"):
            module, _, name = str(arg).partition(" ")
            found = (module, name)
            report.calls += op.name == "INST"
        elif op.name == "STACK_GLOBAL":
            module, name = popped
            if not (isinstance(module, str) and isinstance(name, str)):
                report.findings.append(Finding("WARNING", pos, member,
                                               "STACK_GLOBAL with non-constant name"))
                module, name = str(module), str(name)
            found = (module, name)
        elif op.name in ("REDUCE", "NEWOBJ", "NEWOBJ_EX", "OBJ", "BUILD"):
            report.calls += 1
        result: object = None
        if op.name in ("SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE",
                       "STRING", "BINSTRING", "SHORT_BINSTRING"):
            result = arg
        elif op.name in ("MEMOIZE", "PUT", "BINPUT", "LONG_BINPUT", "DUP") and popped:
            result = popped[-1]  # value-preserving ops: keep the string on the stack
        elif op.name in ("GET", "BINGET", "LONG_BINGET"):
            result = memo.get(int(arg))
        if found:
            name = f"{found[0]}.{found[1]}"
            report.imports.append(name)
            verdict = classify(*found)
            if verdict:
                report.findings.append(Finding(verdict[0], pos, member,
                                               f"imports {name} ({verdict[1]})"))
            result = name
        stack.extend([result] * len(after))
        if op.name in ("PUT", "BINPUT", "LONG_BINPUT"):
            memo[int(arg)] = stack[-1] if stack else None
        elif op.name == "MEMOIZE":
            memo[len(memo)] = stack[-1] if stack else None


def scan_bytes(data: bytes, report: Report, member: str = "") -> None:
    """Scan every pickle in `data` (several may be concatenated, as in legacy torch files)."""
    stream = io.BytesIO(data)
    while stream.tell() < len(data):
        start = stream.tell()
        try:
            _scan_one_pickle(stream, member, report)
        except (ValueError, struct.error, UnicodeDecodeError, IndexError) as exc:
            report.findings.append(Finding("WARNING", start, member,
                                           f"unparseable pickle data ({exc})"))
            return


def scan_file(path: Path) -> Report:
    """Scan a pickle file or a zip checkpoint (.pt/.pth) without executing it."""
    report = Report(str(path))
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist():
                if info.filename.endswith(PICKLE_SUFFIXES):
                    scan_bytes(zf.read(info), report, info.filename)
    else:
        scan_bytes(path.read_bytes(), report)
    return report


def collect(paths: list[Path]) -> list[Path]:
    files: list[Path] = []
    for p in paths:
        if p.is_dir():
            files += sorted(f for f in p.rglob("*") if f.is_file())
        else:
            files.append(p)
    return files


# ---------- demo fixtures, assembled opcode by opcode (never unpickled) ----------
def _u(s: str) -> bytes:
    raw = s.encode()
    return b"X" + struct.pack("<I", len(raw)) + raw


def _g(module: str, name: str) -> bytes:
    return b"c" + f"{module}\n{name}\n".encode()


def build_demo(folder: Path) -> list[Path]:
    """Write three sample model files: clean, backdoored, and a .pt zip with an unknown import."""
    import pickle
    from collections import OrderedDict

    folder.mkdir(parents=True, exist_ok=True)
    clean = folder / "clean_weights.pkl"
    clean.write_bytes(pickle.dumps(OrderedDict(fc1=[0.12, -0.5], fc2=[0.9]), protocol=4))
    floats = b"".join(b"G" + struct.pack(">d", x) for x in (0.12, -0.5))
    evil = folder / "backdoored_model.pkl"
    evil.write_bytes(b"\x80\x02}(" + _u("weights") + b"](" + floats + b"e" + _u("init")
                     + _g("os", "system") + _u("echo pwned") + b"\x85Ru.")
    plugin = folder / "finetuned.pt"
    with zipfile.ZipFile(plugin, "w") as zf:
        zf.writestr("finetuned/data.pkl", b"\x80\x02}" + _u("head")
                    + _g("plugins.custom", "Loader") + b")Rs.")
        zf.writestr("finetuned/version", "3\n")
    return [clean, evil, plugin]


def format_report(r: Report) -> str:
    lines = [f"{r.path}  {r.verdict}  risk {r.score}/100  "
             f"({len(r.imports)} imports, {r.calls} calls)"]
    for f in r.findings:
        where = f"{f.member}@{f.offset}" if f.member else f"byte {f.offset}"
        lines.append(f"  {f.severity:<8} {where:<10} {f.message}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Scan pickled ML models for code execution.")
    ap.add_argument("paths", nargs="*", type=Path, help="files or folders to scan")
    ap.add_argument("--demo", action="store_true", help="build and scan 3 sample models")
    ap.add_argument("--strict", action="store_true", help="exit 1 on SUSPICIOUS too")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    args = ap.parse_args(argv)
    if args.demo:
        tmp = Path(tempfile.mkdtemp(prefix="pickle-demo-"))
        files = build_demo(tmp / "models")
        shown = {str(f): f"models/{f.name}" for f in files}
    else:
        if not args.paths:
            ap.error("give files/folders to scan, or --demo")
        missing = [p for p in args.paths if not p.exists()]
        if missing:
            print(f"error: not found: {missing[0]}", file=sys.stderr)
            return 2
        files, shown = collect(args.paths), {}
    reports = [scan_file(f) for f in files]
    for r in reports:
        r.path = shown.get(r.path, r.path)
    if args.json:
        print(json.dumps([{**asdict(r), "verdict": r.verdict, "score": r.score}
                          for r in reports], indent=2))
    else:
        for r in reports:
            print(format_report(r))
        counts = {v: sum(r.verdict == v for r in reports)
                  for v in ("SAFE", "SUSPICIOUS", "DANGEROUS")}
        print(f"{len(reports)} files: " + ", ".join(f"{n} {v}" for v, n in counts.items()))
    bad = {"DANGEROUS", "SUSPICIOUS"} if args.strict else {"DANGEROUS"}
    return 1 if any(r.verdict in bad for r in reports) else 0


if __name__ == "__main__":
    sys.exit(main())
