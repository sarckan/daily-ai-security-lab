"""Membership Inference Risk Auditor.

Answers a privacy question before a model ships: *can someone tell whether a
given record was in the training set just by looking at the model's loss on
it?* Feed it a CSV with one row per record: the model's loss (or its
confidence in the true class) and whether the record was a training member.
It runs the classic loss-threshold attack against your own model and reports

* the generalisation gap (mean member loss vs non-member loss),
* the attack ROC AUC with a 95% confidence interval,
* the best membership advantage (max TPR - FPR) and its threshold,
* TPR at 1% and 0.1% FPR (the low-false-positive regime that matters),
* the members exposed at 1% FPR, and the most leaky class.

Verdicts LOW / MODERATE / HIGH map to exit codes 0 / 1 / 2 for CI; 3 means
bad input. Standard library only.
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

MEMBER_COLS = ("member", "is_member", "in_train", "train")
LOSS_COLS = ("loss", "nll", "ce_loss")
CONF_COLS = ("confidence", "conf", "p_true", "prob_true")
LABEL_COLS = ("label", "class", "y")
ID_COLS = ("id", "record_id", "row_id")
MIN_CLASS_SIZE = 10
TRUE_VALUES = {"1", "true", "yes", "y", "member", "in"}
FALSE_VALUES = {"0", "false", "no", "n", "nonmember", "out"}

# Verdict thresholds: (AUC, TPR at 1% FPR)
HIGH_AUC, HIGH_TPR1 = 0.75, 0.10
MODERATE_AUC, MODERATE_TPR1 = 0.60, 0.03
EXIT_CODES = {"LOW": 0, "MODERATE": 1, "HIGH": 2}


class InputError(ValueError):
    """Raised for unreadable or unusable input data."""


@dataclass(frozen=True)
class Record:
    rid: str
    loss: float
    member: bool
    label: str | None = None


@dataclass
class AttackStats:
    auc: float
    auc_ci: tuple[float, float]
    advantage: float
    threshold: float
    tpr_at_best: float
    fpr_at_best: float
    tpr_at_1pct: float
    tpr_at_01pct: float


@dataclass
class Report:
    source: str
    n_members: int
    n_nonmembers: int
    mean_loss_members: float
    mean_loss_nonmembers: float
    gap: float
    attack: AttackStats
    exposed: list[str] = field(default_factory=list)
    class_auc: dict[str, float] = field(default_factory=dict)
    verdict: str = "LOW"
    reason: str = ""


def _pick(header: list[str], options: tuple[str, ...]) -> str | None:
    lowered = {h.strip().lower(): h for h in header}
    return next((lowered[o] for o in options if o in lowered), None)


def _parse_member(raw: str, line: int) -> bool:
    value = raw.strip().lower()
    if value in TRUE_VALUES:
        return True
    if value in FALSE_VALUES:
        return False
    raise InputError(f"line {line}: cannot read member flag {raw!r}")


def load_records(path: Path) -> list[Record]:
    """Read a CSV with a member column and a loss or confidence column."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise InputError(f"cannot read {path}: {exc.strerror}") from exc
    reader = csv.DictReader(text.splitlines())
    header = reader.fieldnames or []
    member_col = _pick(header, MEMBER_COLS)
    loss_col, conf_col = _pick(header, LOSS_COLS), _pick(header, CONF_COLS)
    label_col, id_col = _pick(header, LABEL_COLS), _pick(header, ID_COLS)
    if member_col is None or (loss_col is None and conf_col is None):
        raise InputError("CSV needs a 'member' column and a 'loss' or 'confidence' column")
    records: list[Record] = []
    for line, row in enumerate(reader, start=2):
        try:
            if loss_col is not None:
                loss = float(row[loss_col])
            else:
                conf = float(row[conf_col])  # type: ignore[index]
                if not 0.0 <= conf <= 1.0:
                    raise InputError(f"line {line}: confidence {conf} outside [0, 1]")
                loss = -math.log(max(conf, 1e-12))
        except (TypeError, ValueError) as exc:
            if isinstance(exc, InputError):
                raise
            raise InputError(f"line {line}: not a number") from exc
        if math.isnan(loss) or loss < 0:
            raise InputError(f"line {line}: loss must be a non-negative number")
        rid = row[id_col].strip() if id_col else f"row{line}"
        label = row[label_col].strip() if label_col else None
        records.append(Record(rid, loss, _parse_member(row[member_col], line), label))
    return records


def roc_points(records: list[Record]) -> list[tuple[float, float, float]]:
    """(threshold, FPR, TPR) for the rule 'member if loss <= threshold'.

    Records with tied losses are added together, so ties count half in AUC.
    """
    pos = sum(r.member for r in records)
    neg = len(records) - pos
    if pos == 0 or neg == 0:
        raise InputError("need at least one member and one non-member")
    ordered = sorted(records, key=lambda r: r.loss)
    points = [(-math.inf, 0.0, 0.0)]
    tp = fp = 0
    i = 0
    while i < len(ordered):
        t = ordered[i].loss
        while i < len(ordered) and ordered[i].loss == t:
            tp += ordered[i].member
            fp += not ordered[i].member
            i += 1
        points.append((t, fp / neg, tp / pos))
    return points


def auc_from_points(points: list[tuple[float, float, float]]) -> float:
    area = 0.0
    for (_, x0, y0), (_, x1, y1) in zip(points, points[1:]):
        area += (x1 - x0) * (y0 + y1) / 2
    return area


def hanley_mcneil_ci(auc: float, n_pos: int, n_neg: int) -> tuple[float, float]:
    """95% confidence interval for an AUC (Hanley & McNeil, 1982)."""
    q1, q2 = auc / (2 - auc), 2 * auc * auc / (1 + auc)
    var = (auc * (1 - auc) + (n_pos - 1) * (q1 - auc ** 2)
           + (n_neg - 1) * (q2 - auc ** 2)) / (n_pos * n_neg)
    se = math.sqrt(max(var, 0.0))
    return max(0.0, auc - 1.96 * se), min(1.0, auc + 1.96 * se)


def tpr_at_fpr(points: list[tuple[float, float, float]], max_fpr: float) -> float:
    return max(tpr for _, fpr, tpr in points if fpr <= max_fpr + 1e-12)


def attack(records: list[Record]) -> AttackStats:
    points = roc_points(records)
    n_pos = sum(r.member for r in records)
    auc = auc_from_points(points)
    best = max(points[1:], key=lambda p: (p[2] - p[1], -p[0]))
    return AttackStats(
        auc=auc,
        auc_ci=hanley_mcneil_ci(auc, n_pos, len(records) - n_pos),
        advantage=best[2] - best[1],
        threshold=best[0],
        tpr_at_best=best[2],
        fpr_at_best=best[1],
        tpr_at_1pct=tpr_at_fpr(points, 0.01),
        tpr_at_01pct=tpr_at_fpr(points, 0.001),
    )


def exposed_members(records: list[Record], max_fpr: float = 0.01) -> list[str]:
    """Members an attacker flags while wrongly flagging at most max_fpr of non-members."""
    points = roc_points(records)
    allowed = [t for t, fpr, _ in points if fpr <= max_fpr + 1e-12]
    cutoff = max(allowed)
    hits = sorted((r for r in records if r.member and r.loss <= cutoff), key=lambda r: r.loss)
    return [r.rid for r in hits]


def class_aucs(records: list[Record]) -> dict[str, float]:
    by_label: dict[str, list[Record]] = {}
    for r in records:
        if r.label is not None:
            by_label.setdefault(r.label, []).append(r)
    result: dict[str, float] = {}
    for label, group in sorted(by_label.items()):
        pos = sum(r.member for r in group)
        if pos >= MIN_CLASS_SIZE and len(group) - pos >= MIN_CLASS_SIZE:
            result[label] = auc_from_points(roc_points(group))
    return result


def verdict(stats: AttackStats) -> tuple[str, str]:
    if stats.auc >= HIGH_AUC:
        return "HIGH", f"AUC {stats.auc:.2f} >= {HIGH_AUC}"
    if stats.tpr_at_1pct >= HIGH_TPR1:
        return "HIGH", f"TPR@1%FPR {stats.tpr_at_1pct:.1%} >= {HIGH_TPR1:.0%}"
    if stats.auc >= MODERATE_AUC:
        return "MODERATE", f"AUC {stats.auc:.2f} >= {MODERATE_AUC}"
    if stats.tpr_at_1pct >= MODERATE_TPR1:
        return "MODERATE", f"TPR@1%FPR {stats.tpr_at_1pct:.1%} >= {MODERATE_TPR1:.0%}"
    return "LOW", "attack is close to random guessing"


def audit(records: list[Record], source: str = "<memory>") -> Report:
    stats = attack(records)
    members = [r.loss for r in records if r.member]
    others = [r.loss for r in records if not r.member]
    m_mem, m_non = sum(members) / len(members), sum(others) / len(others)
    level, reason = verdict(stats)
    return Report(source, len(members), len(others), m_mem, m_non, m_non - m_mem,
                  stats, exposed_members(records), class_aucs(records), level, reason)


def render(report: Report, top: int = 5) -> str:
    a = report.attack
    lines = [
        f"Membership inference audit: {report.source}",
        f"records          {report.n_members + report.n_nonmembers} "
        f"({report.n_members} members, {report.n_nonmembers} non-members)",
        f"mean loss        members {report.mean_loss_members:.3f}  "
        f"non-members {report.mean_loss_nonmembers:.3f}  gap {report.gap:.3f}",
        f"attack AUC       {a.auc:.3f}  (95% CI {a.auc_ci[0]:.3f}-{a.auc_ci[1]:.3f})",
        f"best advantage   {a.advantage:.3f}  at loss <= {a.threshold:.4f} "
        f"(TPR {a.tpr_at_best:.1%}, FPR {a.fpr_at_best:.1%})",
        f"TPR @ 1% FPR     {a.tpr_at_1pct:.1%}",
        f"TPR @ 0.1% FPR   {a.tpr_at_01pct:.1%}",
        f"exposed members  {len(report.exposed)} at 1% FPR",
    ]
    if report.exposed:
        shown = ", ".join(report.exposed[:top])
        more = f" (+{len(report.exposed) - top} more)" if len(report.exposed) > top else ""
        lines.append(f"                 {shown}{more}")
    if report.class_auc:
        worst = max(report.class_auc, key=report.class_auc.__getitem__)
        parts = "  ".join(f"{k}={v:.3f}" for k, v in report.class_auc.items())
        lines.append(f"AUC per class    {parts}  (most leaky: {worst})")
    lines.append(f"VERDICT: {report.verdict}  ({report.reason})")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Measure how much a model leaks training-set membership through its loss.")
    parser.add_argument("csv", type=Path, help="CSV with member + loss (or confidence) columns")
    parser.add_argument("--json", action="store_true", help="print a JSON report")
    parser.add_argument("--top", type=int, default=5, help="exposed record ids to list")
    args = parser.parse_args(argv)
    try:
        report = audit(load_records(args.csv), args.csv.as_posix())
    except InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3
    print(json.dumps(asdict(report), indent=2) if args.json else render(report, args.top))
    return EXIT_CODES[report.verdict]


if __name__ == "__main__":
    sys.exit(main())
