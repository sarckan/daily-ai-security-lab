"""Classifier Calibration Checker.

Reads a CSV of ``(predicted probability, true label)`` pairs from a binary
classifier (phishing, fraud, alert triage...) and measures whether its
confidence can be trusted: reliability bins, Expected and Maximum
Calibration Error, the Brier score with Murphy's
reliability / resolution / uncertainty decomposition, an ASCII
reliability diagram and a one-parameter fix (temperature scaling fitted
by minimising log-loss). Exit codes make it usable as a CI gate.
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

EPS = 1e-6
PROB_COLS = ("prob", "probability", "score", "confidence", "p", "y_prob")
LABEL_COLS = ("label", "y", "y_true", "true", "target", "truth")
GAP_TOL = 0.03          # |gap| below this counts as "ok" in a bin
BAR_WIDTH = 20


@dataclass
class Bin:
    lo: float
    hi: float
    n: int
    conf: float  # mean predicted probability
    acc: float   # observed fraction of positives
    gap: float   # acc - conf
    status: str  # OVER / UNDER / ok / empty


@dataclass
class Report:
    source: str
    n: int
    base_rate: float
    strategy: str
    bins: list[Bin]
    ece: float
    mce: float
    brier: float
    reliability: float
    resolution: float
    uncertainty: float
    nll: float
    temperature: float
    nll_after: float
    ece_after: float
    brier_after: float
    verdict: str
    reasons: list[str] = field(default_factory=list)


def load_csv(path: Path) -> tuple[list[float], list[int]]:
    """Read probabilities and 0/1 labels. Columns are found by header name."""
    with path.open(newline="", encoding="utf-8") as fh:
        rows = list(csv.reader(line for line in fh if not line.startswith("#")))
    if not rows:
        raise ValueError("empty file")
    header = [h.strip().lower() for h in rows[0]]
    pi = next((header.index(c) for c in PROB_COLS if c in header), None)
    li = next((header.index(c) for c in LABEL_COLS if c in header), None)
    if pi is None or li is None:
        raise ValueError(f"need a probability column {PROB_COLS} and a label column {LABEL_COLS}")
    probs, labels = [], []
    for lineno, row in enumerate(rows[1:], start=2):
        if not row or not "".join(row).strip():
            continue
        p, y = float(row[pi]), row[li].strip().lower()
        if not 0.0 <= p <= 1.0:
            raise ValueError(f"row {lineno}: probability {p} outside [0, 1]")
        if y not in {"0", "1", "true", "false"}:
            raise ValueError(f"row {lineno}: label {y!r} is not 0/1")
        probs.append(p)
        labels.append(1 if y in {"1", "true"} else 0)
    if not probs:
        raise ValueError("no data rows")
    return probs, labels


def make_bins(probs: list[float], labels: list[int], k: int, strategy: str = "width") -> list[Bin]:
    """Group predictions into k equal-width or equal-mass (quantile) bins."""
    groups: list[list[int]] = [[] for _ in range(k)]
    if strategy == "mass":
        order = sorted(range(len(probs)), key=lambda i: probs[i])
        for rank, i in enumerate(order):
            groups[min(k - 1, rank * k // len(order))].append(i)
        edges = [(probs[g[0]], probs[g[-1]]) if g else (0.0, 0.0) for g in groups]
    else:
        for i, p in enumerate(probs):
            groups[min(k - 1, int(p * k))].append(i)
        edges = [(b / k, (b + 1) / k) for b in range(k)]
    bins = []
    for (lo, hi), g in zip(edges, groups):
        if not g:
            bins.append(Bin(lo, hi, 0, 0.0, 0.0, 0.0, "empty"))
            continue
        conf = sum(probs[i] for i in g) / len(g)
        acc = sum(labels[i] for i in g) / len(g)
        gap = acc - conf
        # Overconfident = observed frequency is closer to 0.5 than the prediction.
        status = "ok" if abs(gap) < GAP_TOL else (
            "OVER" if (conf >= 0.5) == (gap < 0) else "UNDER")
        bins.append(Bin(lo, hi, len(g), conf, acc, gap, status))
    return bins


def ece_mce(bins: list[Bin], n: int) -> tuple[float, float]:
    """ECE = sum(n_b / N * |gap_b|); MCE = max |gap_b| over non-empty bins."""
    full = [b for b in bins if b.n]
    return sum(b.n / n * abs(b.gap) for b in full), max(abs(b.gap) for b in full)


def brier(probs: list[float], labels: list[int]) -> float:
    return sum((p - y) ** 2 for p, y in zip(probs, labels)) / len(probs)


def murphy(bins: list[Bin], n: int, base: float) -> tuple[float, float, float]:
    """Murphy decomposition: Brier ~= reliability - resolution + uncertainty."""
    rel = sum(b.n * (b.conf - b.acc) ** 2 for b in bins if b.n) / n
    res = sum(b.n * (b.acc - base) ** 2 for b in bins if b.n) / n
    return rel, res, base * (1 - base)


def logit(p: float) -> float:
    p = min(1 - EPS, max(EPS, p))
    return math.log(p / (1 - p))


def sigmoid(z: float) -> float:
    return 1 / (1 + math.exp(-z)) if z >= 0 else math.exp(z) / (1 + math.exp(z))


def scale(probs: list[float], t: float) -> list[float]:
    """Temperature scaling: p' = sigmoid(logit(p) / T)."""
    return [sigmoid(logit(p) / t) for p in probs]


def nll(probs: list[float], labels: list[int]) -> float:
    """Mean negative log-likelihood (log-loss)."""
    total = 0.0
    for p, y in zip(probs, labels):
        p = min(1 - EPS, max(EPS, p))
        total -= math.log(p if y else 1 - p)
    return total / len(probs)


def fit_temperature(probs: list[float], labels: list[int], lo: float = 0.05, hi: float = 20.0,
                    iters: int = 80) -> float:
    """Golden-section search for T minimising NLL, on a log(T) scale."""
    z = [logit(p) for p in probs]

    def loss(log_t: float) -> float:
        t = math.exp(log_t)
        return nll([sigmoid(v / t) for v in z], labels)

    g = (math.sqrt(5) - 1) / 2
    a, b = math.log(lo), math.log(hi)
    c, d = b - g * (b - a), a + g * (b - a)
    fc, fd = loss(c), loss(d)
    for _ in range(iters):
        if fc < fd:
            b, d, fd = d, c, fc
            c = b - g * (b - a)
            fc = loss(c)
        else:
            a, c, fc = c, d, fd
            d = a + g * (b - a)
            fd = loss(d)
    return math.exp((a + b) / 2)


def analyse(probs: list[float], labels: list[int], k: int = 10, strategy: str = "width",
            ece_max: float = 0.05, mce_max: float = 0.20, source: str = "-") -> Report:
    """Run every metric, fit the temperature and decide the verdict."""
    n = len(probs)
    base = sum(labels) / n
    bins = make_bins(probs, labels, k, strategy)
    ece, mce = ece_mce(bins, n)
    rel, res, unc = murphy(bins, n, base)
    t = fit_temperature(probs, labels)
    fixed = scale(probs, t)
    ece_after, _ = ece_mce(make_bins(fixed, labels, k, strategy), n)
    reasons = []
    if ece > ece_max:
        reasons.append(f"ECE {ece:.3f} > {ece_max:.3f}")
    if mce > mce_max:
        reasons.append(f"MCE {mce:.3f} > {mce_max:.3f}")
    return Report(source, n, base, strategy, bins, ece, mce, brier(probs, labels), rel, res, unc,
                  nll(probs, labels), t, nll(fixed, labels), ece_after, brier(fixed, labels),
                  "MISCALIBRATED" if reasons else "WELL_CALIBRATED", reasons)


def bar(b: Bin) -> str:
    """'#' cells = observed rate, '|' = mean confidence."""
    cells = ["#" if i < round(b.acc * BAR_WIDTH) else "." for i in range(BAR_WIDTH)]
    cells[min(BAR_WIDTH - 1, int(b.conf * BAR_WIDTH))] = "|"
    return "".join(cells)


def render(r: Report) -> str:
    out = [f"Calibration of {r.source}: {r.n} predictions, {r.base_rate:.0%} positive, "
           f"{len(r.bins)} {'equal-mass' if r.strategy == 'mass' else 'equal-width'} bins",
           "bin        n   conf   acc    gap   # observed  | confidence"]
    for b in r.bins:
        rng = f"{b.lo:.1f}-{b.hi:.1f}" if r.strategy == "width" else f"{b.lo:.2f}-{b.hi:.2f}"
        if not b.n:
            out.append(f"{rng:<8} {0:>4}   (empty)")
            continue
        out.append(f"{rng:<8} {b.n:>4}  {b.conf:.2f}  {b.acc:.2f}  {b.gap:+.2f}  {bar(b)} {b.status}")
    out.append(f"ECE {r.ece:.3f}  MCE {r.mce:.3f}  Brier {r.brier:.3f} = rel {r.reliability:.3f}"
               f" - res {r.resolution:.3f} + unc {r.uncertainty:.3f}")
    out.append(f"Temperature scaling: T = {r.temperature:.2f}  NLL {r.nll:.3f} -> {r.nll_after:.3f}")
    out.append(f"After fix: ECE {r.ece:.3f} -> {r.ece_after:.3f}  Brier {r.brier:.3f} -> {r.brier_after:.3f}")
    why = f" ({'; '.join(r.reasons)})" if r.reasons else ""
    out.append(f"Verdict: {r.verdict}{why}")
    return "\n".join(out)


def _round(x: object) -> object:
    if isinstance(x, float):
        return round(x, 4)
    if isinstance(x, list):
        return [_round(v) for v in x]
    if isinstance(x, dict):
        return {k: _round(v) for k, v in x.items()}
    return x


def to_json(r: Report) -> str:
    return json.dumps(_round(asdict(r)), indent=2)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Check whether a binary classifier's probabilities are calibrated.")
    ap.add_argument("file", type=Path, help="CSV with a probability column and a 0/1 label column")
    ap.add_argument("--bins", type=int, default=10, help="number of reliability bins (default 10)")
    ap.add_argument("--strategy", choices=["width", "mass"], default="width",
                    help="equal-width bins (default) or equal-mass (quantile) bins")
    ap.add_argument("--max-ece", type=float, default=0.05, help="ECE threshold (default 0.05)")
    ap.add_argument("--max-mce", type=float, default=0.20, help="MCE threshold (default 0.20)")
    ap.add_argument("--json", action="store_true", help="print a JSON report")
    args = ap.parse_args(argv)
    if not args.file.is_file():
        print(f"error: {args.file} not found", file=sys.stderr)
        return 2
    try:
        probs, labels = load_csv(args.file)
        if args.bins < 1:
            raise ValueError("--bins must be >= 1")
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    report = analyse(probs, labels, args.bins, args.strategy, args.max_ece, args.max_mce, args.file.name)
    print(to_json(report) if args.json else render(report))
    return 0 if report.verdict == "WELL_CALIBRATED" else 1


if __name__ == "__main__":
    sys.exit(main())
