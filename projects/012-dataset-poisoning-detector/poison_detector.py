"""Dataset Poisoning Detector.

Audits a labelled text dataset (CSV with ``text`` and ``label`` columns)
*before* you train on it, looking for three classic data-poisoning signals:

* POI001 backdoor trigger token: a rare token whose samples all carry one
  label, although their remaining text reads as another label.
* POI002 conflicting duplicate: the same text appears with different labels.
* POI003 label-flip suspect: a sample whose nearest neighbours (TF-IDF cosine)
  overwhelmingly agree on a different label.

Standard library only. Exit codes: 0 clean, 1 findings at/above ``--fail-on``,
2 unreadable input.
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import re
import sys
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path

TOKEN_RE = re.compile(r"[a-z0-9']+")
SEVERITY_WEIGHT = {"critical": 40, "high": 25, "medium": 10, "low": 3}
SEVERITY_ORDER = ["critical", "high", "medium", "low"]

Vector = dict[str, float]


@dataclass(frozen=True)
class Sample:
    row: int  # 1-based data row (header excluded)
    text: str
    label: str


@dataclass
class Finding:
    rule: str
    severity: str
    rows: list[int]
    message: str


@dataclass
class Report:
    samples: int
    labels: dict[str, int]
    findings: list[Finding] = field(default_factory=list)

    @property
    def score(self) -> int:
        return min(100, sum(SEVERITY_WEIGHT[f.severity] for f in self.findings))

    @property
    def flagged_rows(self) -> list[int]:
        return sorted({r for f in self.findings for r in f.rows})


def tokenize(text: str) -> list[str]:
    return TOKEN_RE.findall(text.lower())


def normalize(text: str) -> str:
    return " ".join(tokenize(text))


def load_csv(path: Path) -> list[Sample]:
    with path.open(newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        if not reader.fieldnames or not {"text", "label"} <= set(reader.fieldnames):
            raise ValueError("CSV needs 'text' and 'label' columns")
        return [
            Sample(i, (r["text"] or "").strip(), (r["label"] or "").strip())
            for i, r in enumerate(reader, start=1)
        ]


class TfidfIndex:
    """Tiny TF-IDF + cosine index; tokens can be dropped at query time."""

    def __init__(self, samples: list[Sample]) -> None:
        self.samples = samples
        self.tokens = [tokenize(s.text) for s in samples]
        df = Counter(t for toks in self.tokens for t in set(toks))
        n = len(samples)
        self.df = df
        self.idf = {t: math.log((1 + n) / (1 + d)) + 1.0 for t, d in df.items()}
        self.vectors = [self.vectorize(toks) for toks in self.tokens]

    def vectorize(self, toks: list[str], drop: frozenset[str] = frozenset()) -> Vector:
        tf = Counter(t for t in toks if t not in drop)
        vec = {t: c * self.idf.get(t, 1.0) for t, c in tf.items()}
        norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
        return {t: v / norm for t, v in vec.items()}

    @staticmethod
    def cosine(a: Vector, b: Vector) -> float:
        if len(a) > len(b):
            a, b = b, a
        return sum(v * b.get(t, 0.0) for t, v in a.items())

    def neighbours(
        self, i: int, k: int, drop: frozenset[str] = frozenset(), exclude: set[int] | None = None
    ) -> list[tuple[float, int]]:
        query = self.vectorize(self.tokens[i], drop) if drop else self.vectors[i]
        skip = (exclude or set()) | {i}
        sims = [
            (self.cosine(query, v), j) for j, v in enumerate(self.vectors) if j not in skip
        ]
        sims = [s for s in sims if s[0] > 0.0]
        sims.sort(key=lambda s: (-s[0], s[1]))
        return sims[:k]

    def vote(self, neigh: list[tuple[float, int]]) -> tuple[str | None, float]:
        """Similarity-weighted majority label and its share of the vote."""
        weights: dict[str, float] = defaultdict(float)
        for sim, j in neigh:
            weights[self.samples[j].label] += sim
        total = sum(weights.values())
        if not total:
            return None, 0.0
        label, w = max(weights.items(), key=lambda kv: (kv[1], kv[0]))
        return label, w / total


def find_conflicting_duplicates(samples: list[Sample]) -> list[Finding]:
    groups: dict[str, list[Sample]] = defaultdict(list)
    for s in samples:
        groups[normalize(s.text)].append(s)
    out = []
    for group in groups.values():
        labels = sorted({s.label for s in group})
        if len(labels) > 1:
            rows = [s.row for s in group]
            out.append(Finding("POI002", "high", rows,
                               f"same text labelled {' / '.join(labels)}"))
    return out


def _flip_count(index: TfidfIndex, token: str, docs: list[int], label: str, k: int,
                quarantined: set[int]) -> int:
    """Hide the token and let the *other* samples vote on what each one is."""
    drop = frozenset({token})
    mismatched = 0
    for i in docs:
        voted, _ = index.vote(index.neighbours(i, k, drop, exclude=set(docs) | quarantined))
        if voted is not None and voted != label:
            mismatched += 1
    return mismatched


def find_triggers(
    index: TfidfIndex, k: int, max_df_ratio: float, min_support: int, purity: float
) -> list[Finding]:
    """Rare (df <= max_df_ratio * n), label-pure tokens whose samples flip without them.

    Greedy: the strongest trigger is accepted first and its samples are
    quarantined, so poisoned rows can't make innocent tokens look suspicious.
    """
    n = len(index.samples)
    candidates: list[tuple[str, list[int], str]] = []
    for token, df in sorted(index.df.items()):
        if df < min_support or df > max_df_ratio * n:
            continue
        docs = [i for i, toks in enumerate(index.tokens) if token in toks]
        label, hits = Counter(index.samples[i].label for i in docs).most_common(1)[0]
        if hits / df >= purity:
            candidates.append((token, docs, label))
    out: list[Finding] = []
    quarantined: set[int] = set()
    while candidates:
        scored = [(_flip_count(index, t, d, l, k, quarantined) / len(d), t, d, l)
                  for t, d, l in candidates]
        ratio, token, docs, label = max(scored, key=lambda s: (s[0], len(s[2]), s[1]))
        if ratio < 0.5:
            break
        quarantined |= set(docs)
        candidates = [c for c in candidates if c[0] != token]
        flipped = round(ratio * len(docs))
        out.append(Finding("POI001", "critical", [index.samples[i].row for i in docs],
                           f"trigger token '{token}' forces label '{label}' "
                           f"({flipped}/{len(docs)} samples read as another label without it)"))
    return out


def find_label_flips(index: TfidfIndex, k: int, agreement: float, skip: set[int]) -> list[Finding]:
    out = []
    for i, s in enumerate(index.samples):
        if s.row in skip:
            continue
        voted, share = index.vote(index.neighbours(i, k))
        if voted is not None and voted != s.label and share >= agreement:
            out.append(Finding("POI003", "medium", [s.row],
                               f"labelled '{s.label}' but {share:.0%} of {k} neighbours say '{voted}'"))
    return out


def audit(
    samples: list[Sample],
    k: int = 5,
    agreement: float = 0.8,
    max_df_ratio: float = 0.1,
    min_support: int = 3,
    purity: float = 1.0,
) -> Report:
    """Run all checks and return a report sorted by severity."""
    report = Report(len(samples), dict(Counter(s.label for s in samples)))
    if len(samples) < 2:
        return report
    index = TfidfIndex(samples)
    triggers = find_triggers(index, k, max_df_ratio, min_support, purity)
    dups = find_conflicting_duplicates(samples)
    explained = {r for f in triggers + dups for r in f.rows}
    flips = find_label_flips(index, k, agreement, explained)
    report.findings = sorted(triggers + dups + flips,
                             key=lambda f: (SEVERITY_ORDER.index(f.severity), f.rows))
    return report


def format_report(name: str, report: Report) -> str:
    labels = ", ".join(f"{l}={c}" for l, c in sorted(report.labels.items()))
    lines = [f"{name}  {report.samples} samples ({labels})  "
             f"risk {report.score}/100  ({len(report.findings)} findings)"]
    for f in report.findings:
        rows = ("rows " if len(f.rows) > 1 else "row ") + ",".join(map(str, f.rows))
        lines.append(f"  {f.severity.upper():<8} {f.rule}  {rows}: {f.message}")
    if report.findings:
        lines.append(f"  -> review {len(report.flagged_rows)} rows before training")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Find data-poisoning signals in a labelled text CSV.")
    p.add_argument("csv", type=Path)
    p.add_argument("-k", type=int, default=5, help="neighbours per vote (default 5)")
    p.add_argument("--agreement", type=float, default=0.8, help="label-flip vote share (default 0.8)")
    p.add_argument("--fail-on", choices=SEVERITY_ORDER, default="high")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)
    try:
        samples = load_csv(args.csv)
    except (OSError, ValueError, csv.Error) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    report = audit(samples, k=args.k, agreement=args.agreement)
    if args.json:
        print(json.dumps({"samples": report.samples, "labels": report.labels,
                          "score": report.score,
                          "findings": [asdict(f) for f in report.findings]}, indent=2))
    else:
        print(format_report(str(args.csv), report))
    limit = SEVERITY_ORDER.index(args.fail_on)
    return int(any(SEVERITY_ORDER.index(f.severity) <= limit for f in report.findings))


if __name__ == "__main__":
    sys.exit(main())
