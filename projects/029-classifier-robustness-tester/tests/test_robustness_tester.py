from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import robustness_tester as rt  # noqa: E402

EXAMPLES = ROOT / "examples"


@pytest.fixture(scope="module")
def model() -> rt.NaiveBayes:
    return rt.NaiveBayes().fit(rt.load_csv(EXAMPLES / "train.csv"))


def test_tokenize_is_unicode_aware() -> None:
    assert rt.tokenize("Free CASH now!") == ["free", "cash", "now"]
    assert rt.tokenize("fr" + rt.ZERO_WIDTH + "ee") == ["fr", "ee"]


def test_model_separates_clean_examples(model: rt.NaiveBayes) -> None:
    assert model.predict("claim your free cash prize now") == "spam"
    assert model.predict("can we move the meeting to tomorrow") == "ham"
    assert model.spamminess("prize") > 0 > model.spamminess("meeting")
    assert model.spamminess("neverseenword") == 0.0


@pytest.mark.parametrize(
    "fn, word, expected",
    [
        (rt.leetspeak, "free", "fr33"),
        (rt.spacing, "cash", "c a s h"),
        (rt.char_swap, "claim", "calim"),
        (rt.char_swap, "win", "win"),
        (rt.zero_width, "cash", "ca" + rt.ZERO_WIDTH + "sh"),
    ],
)
def test_perturbations(fn, word: str, expected: str) -> None:
    assert fn(word) == expected


def test_homoglyph_looks_same_but_differs() -> None:
    out = rt.homoglyph("cash")
    assert out != "cash" and len(out) == 4 and out.isascii() is False
    assert rt.normalize(out) == "cash"


def test_normalize_undoes_cheap_evasions(model: rt.NaiveBayes) -> None:
    assert rt.normalize("fr" + rt.ZERO_WIDTH + "ee c45h") == "free cash"
    assert rt.normalize("\uff26ree") == "Free"  # full-width F via NFKC
    assert rt.normalize("win f r e e c a s h now", model.vocab) == "win free cash now"
    # plain text and numbers without letters are left alone
    assert rt.normalize("room 214 on Thursday") == "room 214 on Thursday"


def test_segment_prefers_fewest_known_words(model: rt.NaiveBayes) -> None:
    assert rt.segment("afree", model.vocab) == "a free"
    assert rt.segment("zzqx", model.vocab) == "zzqx"


def test_attack_is_greedy_and_bounded(model: rt.NaiveBayes) -> None:
    text = "Get free credit now exclusive offer"
    adv, changed = rt.attack(text, model, rt.leetspeak, budget=6)
    assert model.predict(adv) == "ham"
    assert 1 <= changed <= 6
    _, zero = rt.attack("can we move lunch", model, rt.leetspeak)
    assert zero == 0  # ham has nothing to evade


def test_evaluate_report_numbers(model: rt.NaiveBayes) -> None:
    report = rt.evaluate(model, rt.load_csv(EXAMPLES / "test.csv"))
    by_name = {r.perturbation: r for r in report.results}
    assert report.clean_accuracy == 1.0 and report.clean_accuracy_defended == 1.0
    assert report.detected_spam == 10
    for name in ("homoglyph", "zero-width", "leetspeak", "spacing"):
        assert by_name[name].flipped_raw >= 5
        assert by_name[name].flipped_defended == 0
    assert by_name["char-swap"].flipped_defended == by_name["char-swap"].flipped_raw
    assert report.robustness(False) == 54
    assert report.robustness(True) == 96


def test_cli_text_and_exit_codes(capsys: pytest.CaptureFixture[str]) -> None:
    assert rt.main([]) == 0
    out = capsys.readouterr().out
    assert "Robustness score: 54/100 raw -> 96/100 with normaliser" in out
    assert rt.main(["--max-evasion", "0.1"]) == 1


def test_cli_json(capsys: pytest.CaptureFixture[str]) -> None:
    rt.main(["--json"])
    data = json.loads(capsys.readouterr().out)
    assert data["robustness_defended"] == 96
    assert len(data["results"]) == 5


def test_cli_missing_file(tmp_path: Path) -> None:
    assert rt.main(["--train", str(tmp_path / "nope.csv")]) == 2


def test_custom_dataset(tmp_path: Path) -> None:
    train = tmp_path / "train.csv"
    train.write_text(
        "label,text\nspam,free prize now\nspam,win free cash\nham,see you at lunch\n"
        "ham,meeting moved to friday\n",
        encoding="utf-8",
    )
    test = tmp_path / "test.csv"
    test.write_text("label,text\nspam,free cash prize\nham,lunch on friday\n", encoding="utf-8")
    assert rt.main(["--train", str(train), "--test", str(test), "--json"]) in (0, 1)
