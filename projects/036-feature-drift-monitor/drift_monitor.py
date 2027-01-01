"""Feature Drift Monitor: is production data still the data your detector was trained on?

Compares a reference CSV (the training data of a detection model) with a current
CSV (recent production features) column by column:

* numeric columns: Population Stability Index (PSI) over 10 quantile bins of the
  reference, plus a two-sample Kolmogorov-Smirnov test;
* categorical columns: PSI over the reference categories plus a ``<new>`` bucket
  for values the model has never seen.

Each feature is STABLE (PSI < 0.10), WATCH (< 0.25) or DRIFT. The report ends with
a verdict: OK, WATCH or RETRAIN. Standard library only.
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import random
import sys
from bisect import bisect_right
from dataclasses import asdict, dataclass, field
from pathlib import Path

N_BINS = 10
PSI_WATCH = 0.10
PSI_DRIFT = 0.25
EPS = 1e-4
NEW = "<new>"
EXIT = {"OK": 0, "WATCH": 1, "RETRAIN": 2}


@dataclass
class FeatureReport:
    name: str
    kind: str  # "numeric" | "categorical"
    psi: float
    status: str
    ks_d: float | None = None
    ks_p: float | None = None
    new_share: float = 0.0
    top_shift: str = ""
    bins: list[tuple[str, float, float]] = field(default_factory=list)


def is_numeric(values: list[str]) -> bool:
    """A column is numeric when every non-empty value parses as a float."""
    try:
        return all(math.isfinite(float(v)) for v in values if v != "") and any(values)
    except ValueError:
        return False


def psi(ref_shares: list[float], cur_shares: list[float]) -> float:
    """Population Stability Index: sum((c - r) * ln(c / r)), empty bins floored at EPS."""
    total = 0.0
    for r, c in zip(ref_shares, cur_shares):
        r, c = max(r, EPS), max(c, EPS)
        total += (c - r) * math.log(c / r)
    return total


def status_of(value: float) -> str:
    return "DRIFT" if value >= PSI_DRIFT else "WATCH" if value >= PSI_WATCH else "STABLE"


def quantile_edges(ref: list[float], n_bins: int = N_BINS) -> list[float]:
    """Inner bin edges at the reference quantiles, duplicates removed."""
    s = sorted(ref)
    edges = {s[min(len(s) - 1, (len(s) * i) // n_bins)] for i in range(1, n_bins)}
    return sorted(edges - {s[0]})


def shares(counts: list[int]) -> list[float]:
    n = sum(counts)
    return [c / n if n else 0.0 for c in counts]


def ks_test(a: list[float], b: list[float]) -> tuple[float, float]:
    """Two-sample Kolmogorov-Smirnov statistic D and asymptotic p-value."""
    xa, xb = sorted(a), sorted(b)
    na, nb = len(xa), len(xb)
    d = 0.0
    for x in sorted(set(xa) | set(xb)):
        d = max(d, abs(bisect_right(xa, x) / na - bisect_right(xb, x) / nb))
    ne = na * nb / (na + nb)
    lam = (math.sqrt(ne) + 0.12 + 0.11 / math.sqrt(ne)) * d
    if lam < 0.2:
        return d, 1.0
    p = 2 * sum((-1) ** (k - 1) * math.exp(-2 * k * k * lam * lam) for k in range(1, 101))
    return d, min(1.0, max(0.0, p))


def numeric_report(name: str, ref: list[float], cur: list[float]) -> FeatureReport:
    edges = quantile_edges(ref)
    rc = [0] * (len(edges) + 1)
    cc = [0] * (len(edges) + 1)
    for v in ref:
        rc[bisect_right(edges, v)] += 1
    for v in cur:
        cc[bisect_right(edges, v)] += 1
    rs, cs = shares(rc), shares(cc)
    labels = [f"<{edges[0]:g}"] + [f">={e:g}" for e in edges]
    bins = list(zip(labels, rs, cs))
    value = psi(rs, cs)
    d, p = ks_test(ref, cur)
    top = max(bins, key=lambda b: abs(b[2] - b[1]))
    return FeatureReport(name, "numeric", round(value, 4), status_of(value), round(d, 4),
                         p, 0.0, f"{top[0]}: {top[1]:.0%} -> {top[2]:.0%}", bins)


def categorical_report(name: str, ref: list[str], cur: list[str]) -> FeatureReport:
    cats = sorted(set(ref), key=lambda c: (-ref.count(c), c))
    known = set(cats)
    rc = [ref.count(c) for c in cats] + [0]
    cc = [cur.count(c) for c in cats] + [sum(v not in known for v in cur)]
    rs, cs = shares(rc), shares(cc)
    bins = list(zip(cats + [NEW], rs, cs))
    value = psi(rs, cs)
    top = max(bins, key=lambda b: abs(b[2] - b[1]))
    return FeatureReport(name, "categorical", round(value, 4), status_of(value),
                         new_share=round(cs[-1], 4),
                         top_shift=f"{top[0]}: {top[1]:.0%} -> {top[2]:.0%}", bins=bins)


def load_csv(path: Path) -> dict[str, list[str]]:
    with path.open(newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    if not rows:
        raise ValueError(f"{path}: no data rows")
    return {k: [r[k].strip() for r in rows] for k in rows[0]}


def compare(ref: dict[str, list[str]], cur: dict[str, list[str]],
            ignore: tuple[str, ...] = ()) -> list[FeatureReport]:
    missing = [c for c in ref if c not in cur and c not in ignore]
    if missing:
        raise ValueError(f"current data lacks columns: {', '.join(missing)}")
    reports = []
    for name, rvals in ref.items():
        if name in ignore:
            continue
        cvals = cur[name]
        if is_numeric(rvals) and is_numeric(cvals):
            reports.append(numeric_report(name, [float(v) for v in rvals if v],
                                          [float(v) for v in cvals if v]))
        else:
            reports.append(categorical_report(name, rvals, cvals))
    return sorted(reports, key=lambda r: -r.psi)


def verdict(reports: list[FeatureReport]) -> str:
    states = {r.status for r in reports}
    return "RETRAIN" if "DRIFT" in states else "WATCH" if "WATCH" in states else "OK"


def render(reports: list[FeatureReport]) -> str:
    lines = [f"{'feature':<16}{'type':<6}{'PSI':>7}  {'status':<7} detail"]
    for r in reports:
        if r.kind == "numeric":
            detail = f"KS D={r.ks_d:.2f} p={r.ks_p:.1e}; {r.top_shift}"
        else:
            detail = f"new {r.new_share:.0%}; {r.top_shift}"
        lines.append(f"{r.name:<16}{r.kind[:3]:<6}{r.psi:>7.3f}  {r.status:<7} {detail}")
    counts = {s: sum(r.status == s for r in reports) for s in ("DRIFT", "WATCH", "STABLE")}
    lines.append(f"{counts['DRIFT']} drift, {counts['WATCH']} watch, "
                 f"{counts['STABLE']} stable  -> {verdict(reports)}")
    return "\n".join(lines)


def synth(n: int, seed: int, shifted: bool) -> list[dict[str, object]]:
    """Login-risk model features; ``shifted`` adds a night-time brute-force wave,
    a passkey rollout and a new country, while session and traffic stay the same."""
    rng = random.Random(seed)
    rows = []
    for _ in range(n):
        night = shifted and rng.random() < 0.30
        hour = rng.choice([1, 2, 3, 4]) if night else int(min(23, max(0, rng.gauss(13, 3.5))))
        failed = rng.choice([4, 5, 6, 8]) if night else min(9, int(rng.expovariate(1.6)))
        countries = ["PL", "DE", "US", "GB", "FR"]
        weights = [50, 20, 15, 10, 5]
        if shifted:
            countries, weights = countries + ["BR"], weights + [9]
        auth = ["password", "sso", "passkey"]
        aw = [50, 38, 12] if shifted else [60, 35, 5]
        rows.append({
            "hour": hour,
            "failed_attempts": failed,
            "session_minutes": round(rng.lognormvariate(2.5, 0.6), 1),
            "bytes_out_kb": round(rng.lognormvariate(5.0, 0.8), 1),
            "country": rng.choices(countries, weights)[0],
            "auth_method": rng.choices(auth, aw)[0],
        })
    return rows


def write_csv(path: Path, rows: list[dict[str, object]]) -> None:
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="drift_monitor", description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="compare reference and current CSV")
    c.add_argument("reference", type=Path)
    c.add_argument("current", type=Path)
    c.add_argument("--ignore", default="", help="comma-separated columns to skip (ids, labels)")
    c.add_argument("--json", action="store_true")
    g = sub.add_parser("generate", help="write the example CSVs")
    g.add_argument("outdir", type=Path)
    args = ap.parse_args(argv)

    if args.cmd == "generate":
        args.outdir.mkdir(parents=True, exist_ok=True)
        write_csv(args.outdir / "reference.csv", synth(2000, 7, shifted=False))
        write_csv(args.outdir / "current.csv", synth(800, 8, shifted=True))
        print(f"wrote {args.outdir}/reference.csv (2000 rows), current.csv (800 rows)")
        return 0
    try:
        ignore = tuple(x.strip() for x in args.ignore.split(",") if x.strip())
        reports = compare(load_csv(args.reference), load_csv(args.current), ignore)
    except (OSError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3
    result = verdict(reports)
    if args.json:
        print(json.dumps({"verdict": result, "features": [asdict(r) for r in reports]},
                         indent=2))
    else:
        print(render(reports))
    return EXIT[result]


if __name__ == "__main__":
    sys.exit(main())
