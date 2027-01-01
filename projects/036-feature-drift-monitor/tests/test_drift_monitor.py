"""Tests for the Feature Drift Monitor."""

import json
import math
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import drift_monitor as dm  # noqa: E402

EXAMPLES = ROOT / "examples"


def test_psi_is_zero_for_identical_and_grows_with_shift() -> None:
    assert dm.psi([0.5, 0.5], [0.5, 0.5]) == 0.0
    small = dm.psi([0.5, 0.5], [0.55, 0.45])
    big = dm.psi([0.5, 0.5], [0.9, 0.1])
    assert 0 < small < big
    expected = (0.9 - 0.5) * math.log(0.9 / 0.5) + (0.1 - 0.5) * math.log(0.1 / 0.5)
    assert math.isclose(big, expected)


def test_psi_handles_empty_bins() -> None:
    assert math.isfinite(dm.psi([1.0, 0.0], [0.0, 1.0]))


def test_status_thresholds() -> None:
    assert dm.status_of(0.05) == "STABLE"
    assert dm.status_of(0.10) == "WATCH"
    assert dm.status_of(0.25) == "DRIFT"


def test_quantile_edges_make_balanced_bins() -> None:
    ref = [float(i) for i in range(1000)]
    edges = dm.quantile_edges(ref)
    assert len(edges) == 9 and edges[0] == 100.0
    assert dm.quantile_edges([0.0] * 50 + [1.0] * 50) == [1.0]


def test_ks_detects_shift_but_not_noise() -> None:
    rng = random.Random(1)
    a = [rng.gauss(0, 1) for _ in range(500)]
    b = [rng.gauss(0, 1) for _ in range(500)]
    c = [rng.gauss(1, 1) for _ in range(500)]
    d_same, p_same = dm.ks_test(a, b)
    d_shift, p_shift = dm.ks_test(a, c)
    assert p_same > 0.01 and p_shift < 1e-10 and d_shift > d_same


def test_numeric_detection() -> None:
    assert dm.is_numeric(["1", "2.5", ""])
    assert not dm.is_numeric(["1", "PL"])
    assert not dm.is_numeric(["nan"])


def test_new_category_goes_to_new_bucket() -> None:
    r = dm.categorical_report("country", ["PL"] * 90 + ["DE"] * 10, ["PL"] * 80 + ["BR"] * 20)
    assert r.new_share == 0.2
    assert r.bins[-1][0] == dm.NEW and r.status == "DRIFT"


def test_same_data_is_ok() -> None:
    ref = dm.load_csv(EXAMPLES / "reference.csv")
    reports = dm.compare(ref, ref)
    assert dm.verdict(reports) == "OK"
    assert all(r.psi == 0 for r in reports)


def test_fresh_sample_from_same_process_is_stable() -> None:
    def as_cols(rows):
        return {k: [str(r[k]) for r in rows] for k in rows[0]}
    reports = dm.compare(as_cols(dm.synth(2000, 1, False)), as_cols(dm.synth(800, 2, False)))
    assert dm.verdict(reports) == "OK"


def test_example_flags_the_right_features() -> None:
    reports = dm.compare(dm.load_csv(EXAMPLES / "reference.csv"),
                         dm.load_csv(EXAMPLES / "current.csv"))
    status = {r.name: r.status for r in reports}
    assert status["hour"] == status["failed_attempts"] == status["country"] == "DRIFT"
    assert status["auth_method"] == "WATCH"
    assert status["session_minutes"] == status["bytes_out_kb"] == "STABLE"
    assert dm.verdict(reports) == "RETRAIN"
    assert reports[0].psi >= reports[-1].psi


def test_missing_column_is_an_error(tmp_path: Path) -> None:
    (tmp_path / "cur.csv").write_text("hour\n3\n", encoding="utf-8")
    code = dm.main(["check", str(EXAMPLES / "reference.csv"), str(tmp_path / "cur.csv")])
    assert code == 3


def test_ignore_and_json_output(capsys) -> None:
    code = dm.main(["check", str(EXAMPLES / "reference.csv"), str(EXAMPLES / "current.csv"),
                    "--ignore", "hour,country,failed_attempts", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert code == 1 and data["verdict"] == "WATCH"
    assert {f["name"] for f in data["features"]} == {
        "auth_method", "session_minutes", "bytes_out_kb"}


def test_cli_exit_codes(tmp_path: Path) -> None:
    assert dm.main(["generate", str(tmp_path)]) == 0
    ref, cur = tmp_path / "reference.csv", tmp_path / "current.csv"
    assert dm.main(["check", str(ref), str(cur)]) == 2
    assert dm.main(["check", str(ref), str(ref)]) == 0
    assert ref.read_bytes() == (EXAMPLES / "reference.csv").read_bytes()
