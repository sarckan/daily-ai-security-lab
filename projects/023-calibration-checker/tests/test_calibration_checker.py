"""Tests for the Classifier Calibration Checker. Data is built at runtime."""
from __future__ import annotations

import json
import math
import random
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import calibration_checker as cc  # noqa: E402

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "scores.csv"


def synthetic(n: int, sharpen: float, seed: int = 7) -> tuple[list[float], list[int]]:
    """Labels drawn from the true risk q; the model reports sigmoid(sharpen * logit(q))."""
    rng = random.Random(seed)
    probs, labels = [], []
    for _ in range(n):
        z = rng.gauss(0.0, 1.2)
        labels.append(1 if rng.random() < cc.sigmoid(z) else 0)
        probs.append(cc.sigmoid(sharpen * z))
    return probs, labels


def write(tmp_path: Path, text: str) -> Path:
    f = tmp_path / "s.csv"
    f.write_text(text)
    return f


def test_load_csv_detects_columns(tmp_path: Path) -> None:
    f = write(tmp_path, "id,score,y_true\na,0.9,1\nb,0.2,false\n\n")
    assert cc.load_csv(f) == ([0.9, 0.2], [1, 0])


@pytest.mark.parametrize("body", ["x,y\n0.5,1\n", "prob,label\n1.5,1\n", "prob,label\n0.5,2\n", ""])
def test_load_csv_rejects_bad_input(tmp_path: Path, body: str) -> None:
    with pytest.raises(ValueError):
        cc.load_csv(write(tmp_path, body))


def test_equal_width_bins_and_ece_by_hand() -> None:
    probs = [0.05, 0.05, 0.95, 0.95]
    labels = [0, 1, 1, 1]
    bins = cc.make_bins(probs, labels, 2)
    assert [b.n for b in bins] == [2, 2]
    assert bins[0].acc == 0.5 and bins[1].acc == 1.0
    ece, mce = cc.ece_mce(bins, 4)
    assert ece == pytest.approx(0.5 * 0.45 + 0.5 * 0.05)
    assert mce == pytest.approx(0.45)


def test_top_edge_and_empty_bins() -> None:
    bins = cc.make_bins([1.0, 0.0], [1, 0], 5)
    assert bins[4].n == 1 and bins[0].n == 1
    assert [b.status for b in bins[1:4]] == ["empty"] * 3


def test_equal_mass_bins_are_balanced() -> None:
    probs, labels = synthetic(300, 1.0)
    bins = cc.make_bins(probs, labels, 6, "mass")
    assert [b.n for b in bins] == [50] * 6
    assert all(b.lo <= b.hi for b in bins)


def test_over_and_under_confidence_labels() -> None:
    over = cc.make_bins([0.95] * 10, [1] * 6 + [0] * 4, 1)[0]
    under = cc.make_bins([0.6] * 10, [1] * 9 + [0], 1)[0]
    low_over = cc.make_bins([0.05] * 10, [1] * 4 + [0] * 6, 1)[0]
    assert (over.status, under.status, low_over.status) == ("OVER", "UNDER", "OVER")


def test_brier_and_murphy_decomposition_add_up() -> None:
    probs = [0.1] * 10 + [0.9] * 10
    labels = [0] * 9 + [1] + [1] * 7 + [0] * 3
    n, base = 20, sum(labels) / 20
    bins = cc.make_bins(probs, labels, 10)
    rel, res, unc = cc.murphy(bins, n, base)
    # Exact when every forecast inside a bin is identical.
    assert cc.brier(probs, labels) == pytest.approx(rel - res + unc)
    assert unc == pytest.approx(base * (1 - base))


def test_temperature_recovers_known_sharpening() -> None:
    probs, labels = synthetic(4000, 2.5)
    t = cc.fit_temperature(probs, labels)
    assert 2.1 < t < 2.9
    assert cc.nll(cc.scale(probs, t), labels) < cc.nll(probs, labels)


def test_calibrated_model_passes_and_t_near_one() -> None:
    probs, labels = synthetic(4000, 1.0, seed=3)
    r = cc.analyse(probs, labels)
    assert r.verdict == "WELL_CALIBRATED" and r.reasons == []
    assert 0.85 < r.temperature < 1.15


def test_overconfident_model_fails_and_fix_helps() -> None:
    probs, labels = synthetic(2000, 3.0)
    r = cc.analyse(probs, labels)
    assert r.verdict == "MISCALIBRATED"
    assert r.temperature > 1 and r.ece_after < r.ece / 2 and r.brier_after < r.brier


def test_underconfident_model_gets_t_below_one() -> None:
    probs, labels = synthetic(3000, 0.4)
    r = cc.analyse(probs, labels)
    assert r.temperature < 1 and r.verdict == "MISCALIBRATED"


def test_logit_and_sigmoid_are_stable() -> None:
    assert math.isfinite(cc.logit(0.0)) and math.isfinite(cc.logit(1.0))
    assert cc.sigmoid(-1000) == 0.0 and cc.sigmoid(1000) == 1.0
    assert cc.sigmoid(cc.logit(0.3)) == pytest.approx(0.3)


def test_example_file_cli(capsys: pytest.CaptureFixture[str]) -> None:
    assert cc.main([str(EXAMPLE)]) == 1
    out = capsys.readouterr().out
    assert "Verdict: MISCALIBRATED" in out and "Temperature scaling: T =" in out
    assert len(out.strip().splitlines()) == 16


def test_json_output(capsys: pytest.CaptureFixture[str]) -> None:
    assert cc.main([str(EXAMPLE), "--json", "--strategy", "mass", "--bins", "5"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["n"] == 400 and len(data["bins"]) == 5 and data["strategy"] == "mass"
    assert data["ece_after"] < data["ece"]


def test_thresholds_and_errors(tmp_path: Path) -> None:
    assert cc.main([str(EXAMPLE), "--max-ece", "0.5", "--max-mce", "0.5"]) == 0
    assert cc.main([str(tmp_path / "missing.csv")]) == 2
    assert cc.main([str(write(tmp_path, "prob,label\n0.5,maybe\n"))]) == 2
