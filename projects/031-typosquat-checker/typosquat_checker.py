"""Dependency Typosquat Checker.

Reads a ``requirements.txt`` or ``pyproject.toml`` and compares every
dependency name with a built-in list of popular PyPI packages. A name that is
not itself popular but sits suspiciously close to one is flagged:

    T1  separator confusion  ``scikitlearn``    vs ``scikit-learn``  HIGH
    T2  one edit away        ``reqeusts``       vs ``requests``      HIGH
    T3  two edits away       ``tensrflw``       vs ``tensorflow``    MEDIUM
    T4  lookalike chars      ``djang0``         vs ``django``        HIGH
    T5  affix squatting      ``pandas-python``  vs ``pandas``        MEDIUM
    T6  non-ASCII homoglyph  ``numpу`` (Cyrillic у) vs ``numpy``     HIGH

Nothing is downloaded and nothing is installed: the check runs before
``pip install`` ever sees the name. Exit codes: 0 clean, 1 a finding at or
above ``--fail-on``, 2 unreadable input or no dependencies.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from dataclasses import asdict, dataclass
from pathlib import Path

POPULAR: frozenset[str] = frozenset("""
boto3 botocore urllib3 requests setuptools certifi charset-normalizer idna
typing-extensions python-dateutil s3transfer packaging six numpy pyyaml s3fs
fsspec pip cryptography google-api-core cffi pycparser pandas
importlib-metadata attrs protobuf pydantic pydantic-core rsa zipp pyasn1
pyasn1-modules jmespath click platformdirs pytz colorama markupsafe jinja2
wheel filelock tomli pyjwt awscli virtualenv pluggy pytest wrapt cachetools
annotated-types sqlalchemy iniconfig jsonschema aiohttp multidict yarl
frozenlist aiosignal psutil pyparsing docutils exceptiongroup oauthlib
requests-oauthlib scipy pillow tzdata greenlet soupsieve beautifulsoup4
decorator lxml werkzeug flask h11 httpx httpcore anyio sniffio tqdm openpyxl
more-itertools grpcio google-auth pyopenssl distlib coverage tomlkit
matplotlib kiwisolver cycler fonttools contourpy regex joblib threadpoolctl
scikit-learn networkx sympy mpmath torch torchvision tensorflow keras
transformers tokenizers huggingface-hub safetensors django fastapi starlette
uvicorn gunicorn redis celery kombu psycopg2 psycopg2-binary pymysql paramiko
bcrypt pynacl black isort flake8 mypy ruff pylint rich typer tabulate
simplejson ujson orjson requests-toolbelt websocket-client websockets
selenium playwright docker kubernetes openai langchain tiktoken nltk spacy
xgboost lightgbm seaborn plotly opencv-python pyarrow polars sentry-sdk
markdown pygments toml termcolor tenacity python-dotenv marshmallow alembic
mako itsdangerous blinker arrow pendulum pymongo elasticsearch numba llvmlite
cython ipython jupyter notebook cloudpickle dill msgpack pycryptodome passlib
python-jose h5py scikit-image imageio shapely pyproj
""".split())

WEIGHTS = {"HIGH": 25, "MEDIUM": 10}
SEVERITY = {"T1": "HIGH", "T2": "HIGH", "T3": "MEDIUM", "T4": "HIGH", "T5": "MEDIUM", "T6": "HIGH"}
PREFIXES = ("python-", "python3-", "py-", "pip-", "lib")
SUFFIXES = ("-python", "-py", "-dev", "-lib", "-sdk", "-api", "-official", "-latest", "2", "3")
LOOKALIKE = (("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("i", "l"),
             ("3", "e"), ("4", "a"), ("5", "s"), ("7", "t"))
CONFUSABLES = str.maketrans("аеорсухіјѕԁɡ", "aeopcyxijsdg")  # Cyrillic/Latin lookalikes
NAME = re.compile(r"^\s*([^\s\[\]<>=!~;@#,()]+)")


@dataclass
class Finding:
    """One suspicious dependency name."""

    name: str
    line: int
    rule: str
    severity: str
    target: str
    detail: str


def normalize(name: str) -> str:
    """PEP 503 normalisation: lower-case, runs of ``-_.`` become ``-``."""
    return re.sub(r"[-_.]+", "-", name).lower()


def skeleton(name: str) -> str:
    """Collapse visually confusable character sequences to one form."""
    out = name.replace("-", "")
    for src, dst in LOOKALIKE:
        out = out.replace(src, dst)
    return out


def edit_distance(a: str, b: str, limit: int = 2) -> int:
    """Optimal-string-alignment distance (adjacent swaps cost 1), capped at limit+1."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb))
            if i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        if min(cur) > limit:
            return limit + 1
        prev2, prev = prev, cur
    return min(prev[-1], limit + 1)


def edit_kind(cand: str, target: str) -> str:
    """Describe a single edit in words."""
    if len(cand) > len(target):
        return "extra letter"
    if len(cand) < len(target):
        return "missing letter"
    diff = [i for i, (x, y) in enumerate(zip(cand, target)) if x != y]
    if len(diff) == 2 and diff[1] == diff[0] + 1:
        return "swapped letters"
    return "wrong letter"


def classify(raw: str, popular: frozenset[str]) -> tuple[str, str, str] | None:
    """Return (rule, target, detail) for the strongest match, or None if the name looks fine."""
    name = normalize(raw)
    if name in popular:
        return None
    if not name.isascii():
        ascii_name = name.translate(CONFUSABLES)
        target = ascii_name if ascii_name in popular else "?"
        return "T6", target, f"non-ASCII characters {sorted(set(c for c in name if not c.isascii()))}"
    flat = name.replace("-", "")
    for pop in sorted(popular):
        if flat == pop.replace("-", ""):
            return "T1", pop, "same letters, different separators"
    skel = skeleton(name)
    for pop in sorted(popular):
        if len(pop) >= 4 and skel == skeleton(pop):
            return "T4", pop, "lookalike characters"
    best: tuple[int, str] | None = None
    for pop in sorted(popular):
        if len(pop) >= 4 and len(name) >= 4:
            d = edit_distance(name, pop)
            if d <= 2 and (best is None or d < best[0]):
                best = (d, pop)
    if best and best[0] == 1:
        return "T2", best[1], f"one edit away ({edit_kind(name, best[1])})"
    for pop in sorted(popular):
        for pre in PREFIXES:
            if name == pre + pop:
                return "T5", pop, f"prefix '{pre}' added"
        for suf in SUFFIXES:
            if name == pop + suf:
                return "T5", pop, f"suffix '{suf}' added"
    if best and best[0] == 2 and len(best[1]) >= 8:
        return "T3", best[1], "two edits away"
    return None


def parse_requirements(text: str) -> list[tuple[str, int]]:
    """Extract (name, line) pairs from requirements.txt text."""
    deps: list[tuple[str, int]] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.split(" #", 1)[0].strip()
        if not stripped or stripped.startswith(("#", "-")) or "://" in stripped.split()[0]:
            continue
        match = NAME.match(stripped)
        if match:
            deps.append((match.group(1), lineno))
    return deps


def parse_pyproject(text: str) -> list[tuple[str, int]]:
    """Extract dependency names from [project] dependencies and optional-dependencies."""
    project = tomllib.loads(text).get("project", {})
    specs = list(project.get("dependencies", []))
    for group in project.get("optional-dependencies", {}).values():
        specs.extend(group)
    lines = text.splitlines()
    deps: list[tuple[str, int]] = []
    for spec in specs:
        match = NAME.match(spec)
        if match:
            name = match.group(1)
            lineno = next((i for i, ln in enumerate(lines, 1) if f'"{name}' in ln or f"'{name}" in ln), 0)
            deps.append((name, lineno))
    return deps


def check(deps: list[tuple[str, int]], popular: frozenset[str] = POPULAR,
          allow: frozenset[str] = frozenset()) -> list[Finding]:
    """Classify every dependency; allow-listed names are skipped."""
    findings = []
    for raw, line in deps:
        if normalize(raw) in allow:
            continue
        hit = classify(raw, popular)
        if hit:
            rule, target, detail = hit
            findings.append(Finding(raw, line, rule, SEVERITY[rule], target, detail))
    return findings


def risk_score(findings: list[Finding]) -> int:
    """HIGH = 25, MEDIUM = 10 points, capped at 100."""
    return min(100, sum(WEIGHTS[f.severity] for f in findings))


def verdict(findings: list[Finding]) -> str:
    if any(f.severity == "HIGH" for f in findings):
        return "LIKELY TYPOSQUAT"
    return "SUSPICIOUS" if findings else "CLEAN"


def render(deps: list[tuple[str, int]], findings: list[Finding], n_popular: int) -> str:
    """Human-readable report."""
    out = [f"Checked {len(deps)} dependencies against {n_popular} popular packages", ""]
    width = max([len(f.name) for f in findings] + [8])
    for f in findings:
        out.append(f"{f.severity:<7}{f.rule}  {f.name:<{width}}  line {f.line:<3} "
                   f"looks like '{f.target}': {f.detail}")
    flagged = {f.name for f in findings}
    ok = [name for name, _ in deps if name not in flagged]
    if findings:
        out.append("")
    out.append(f"OK ({len(ok)}): {', '.join(ok) if ok else '-'}")
    highs = sum(f.severity == "HIGH" for f in findings)
    out.append(f"Risk score: {risk_score(findings)}/100  verdict: {verdict(findings)} "
               f"({highs} HIGH, {len(findings) - highs} MEDIUM)")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Flag dependency names that imitate popular PyPI packages.")
    parser.add_argument("file", help="requirements.txt, pyproject.toml or - for stdin")
    parser.add_argument("--allow", action="append", default=[], help="name to trust (repeatable)")
    parser.add_argument("--popular", help="file with extra popular names, one per line")
    parser.add_argument("--fail-on", choices=["HIGH", "MEDIUM"], default="HIGH")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args(argv)
    try:
        text = sys.stdin.read() if args.file == "-" else Path(args.file).read_text(encoding="utf-8")
        deps = parse_pyproject(text) if args.file.endswith(".toml") else parse_requirements(text)
        popular = set(POPULAR)
        if args.popular:
            popular |= {normalize(n) for n in Path(args.popular).read_text().split()}
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not deps:
        print("error: no dependencies found", file=sys.stderr)
        return 2
    findings = check(deps, frozenset(popular), frozenset(normalize(a) for a in args.allow))
    if args.json:
        print(json.dumps({"checked": len(deps), "risk_score": risk_score(findings),
                          "verdict": verdict(findings),
                          "findings": [asdict(f) for f in findings]}, indent=2, ensure_ascii=False))
    else:
        print(render(deps, findings, len(popular)))
    levels = ["MEDIUM", "HIGH"]
    threshold = levels.index(args.fail_on)
    return 1 if any(levels.index(f.severity) >= threshold for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
