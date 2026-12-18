from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "examples"))

import generate_losses  # noqa: E402
import mia_auditor as m  # noqa: E402


def recs(members: list[float], others: list[float], label: str | None = None) -> list[m.Record]:
    out = [m.Record(f"m{i}", x, True, label) for i, x in enumerate(members)]
    out += [m.Record(f"n{i}", x, False, label) for i, x in enumerate(others)]
    return out


def write_csv(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "data.csv"
    path.write_text(text, encoding="utf-8")
    return path


def test_perfect_separation_gives_auc_one_and_advantage_one() -> None:
    stats = m.attack(recs([0.01, 0.02, 0.03], [1.0, 2.0, 3.0]))
    assert stats.auc == pytest.approx(1.0)
    assert stats.advantage == pytest.approx(1.0)
    assert stats.threshold == pytest.approx(0.03)
    assert stats.tpr_at_1pct == pytest.approx(1.0)


def test_identical_losses_give_random_guess() -> None:
    stats = m.attack(recs([0.5] * 4, [0.5] * 4))
    assert stats.auc == pytest.approx(0.5)
    assert stats.advantage == pytest.approx(0.0)


def test_auc_matches_mann_whitney_with_ties() -> None:
    members, others = [0.1, 0.2, 0.2, 0.4], [0.2, 0.3, 0.5]
    wins = sum((x < y) + 0.5 * (x == y) for x in members for y in others)
    expected = wins / (len(members) * len(others))
    assert m.attack(recs(members, others)).auc == pytest.approx(expected)


def test_reversed_model_is_below_half() -> None:
    assert m.attack(recs([2.0, 3.0], [0.1, 0.2])).auc == pytest.approx(0.0)


def test_tpr_at_low_fpr_respects_budget() -> None:
    members = [0.01 * i for i in range(1, 101)]
    others = [0.005] + [5.0] * 99            # one non-member beats every member
    stats = m.attack(recs(members, others))
    assert stats.tpr_at_1pct == pytest.approx(1.0)   # 1 FP of 100 = 1% allowed
    assert stats.tpr_at_01pct == pytest.approx(0.0)  # no FP allowed


def test_exposed_members_sorted_by_loss() -> None:
    exposed = m.exposed_members(recs([0.3, 0.1, 0.2, 9.0], [1.0, 2.0, 3.0]))
    assert exposed == ["m1", "m2", "m0"]


def test_hanley_mcneil_interval_contains_auc() -> None:
    lo, hi = m.hanley_mcneil_ci(0.8, 100, 100)
    assert lo < 0.8 < hi
    assert 0.0 <= lo and hi <= 1.0


def test_class_auc_skips_small_classes() -> None:
    big = recs([0.1] * 10, [1.0] * 10, "a")
    small = recs([0.1] * 3, [1.0] * 3, "b")
    assert m.class_aucs(big + small) == {"a": pytest.approx(1.0)}


@pytest.mark.parametrize(
    ("auc", "tpr1", "level"),
    [(0.80, 0.0, "HIGH"), (0.55, 0.12, "HIGH"), (0.65, 0.0, "MODERATE"),
     (0.52, 0.05, "MODERATE"), (0.52, 0.01, "LOW")],
)
def test_verdict_thresholds(auc: float, tpr1: float, level: str) -> None:
    stats = m.AttackStats(auc, (auc, auc), 0.0, 0.0, 0.0, 0.0, tpr1, 0.0)
    assert m.verdict(stats)[0] == level


def test_load_confidence_column_converts_to_loss(tmp_path: Path) -> None:
    path = write_csv(tmp_path, "confidence,member\n1.0,yes\n0.5,no\n")
    rows = m.load_records(path)
    assert rows[0].loss == pytest.approx(0.0)
    assert rows[1].loss == pytest.approx(0.6931, abs=1e-4)
    assert [r.member for r in rows] == [True, False]


@pytest.mark.parametrize(
    "text",
    ["loss\n0.1\n", "loss,member\nabc,1\n", "loss,member\n0.1,maybe\n",
     "loss,member\n-1,1\n", "confidence,member\n1.5,1\n", "loss,member\n0.1,1\n0.2,1\n"],
)
def test_bad_input_exits_3(tmp_path: Path, text: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert m.main([str(write_csv(tmp_path, text))]) == 3
    assert "error:" in capsys.readouterr().err


def test_missing_file_exits_3(tmp_path: Path) -> None:
    assert m.main([str(tmp_path / "nope.csv")]) == 3


def test_examples_end_to_end(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    over, reg = tmp_path / "over.csv", tmp_path / "reg.csv"
    generate_losses.write(over, generate_losses.simulate(26, overfit=True))
    generate_losses.write(reg, generate_losses.simulate(27, overfit=False))
    assert m.main([str(over)]) == 2
    out = capsys.readouterr().out
    assert "VERDICT: HIGH" in out and "most leaky: fraud" in out
    assert m.main([str(reg), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["verdict"] == "LOW"
    assert data["attack"]["auc"] < 0.6


def test_committed_examples_match_generator(tmp_path: Path) -> None:
    fresh = tmp_path / "over.csv"
    generate_losses.write(fresh, generate_losses.simulate(26, overfit=True))
    committed = ROOT / "examples" / "overfit_model.csv"
    assert fresh.read_text() == committed.read_text()
