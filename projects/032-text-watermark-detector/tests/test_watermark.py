"""Tests for the Text Watermark Detector."""

import json
import math
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import watermark as wm  # noqa: E402

ARTICLE = (ROOT / "examples" / "article.txt").read_text(encoding="utf-8")
KEY = b"test-key"


def test_every_word_belongs_to_one_group() -> None:
    words = [w for g in wm.SYNONYM_GROUPS for w in g if not w.endswith("_")]
    assert len(words) == len(set(words))
    assert all(len(wm.candidates(w)) >= 2 for w in words)


def test_green_split_is_keyed_and_balanced() -> None:
    pairs = [(f"w{i}", "data") for i in range(4000)]
    rate = sum(wm.is_green(KEY, p, w) for p, w in pairs) / len(pairs)
    assert 0.46 < rate < 0.54
    other = [wm.is_green(b"other", p, w) for p, w in pairs]
    assert other != [wm.is_green(KEY, p, w) for p, w in pairs]


def test_z_score_formula() -> None:
    assert wm.z_score(50, 100) == 0.0
    assert math.isclose(wm.z_score(60, 100), 2.0)
    assert wm.z_score(0, 0) == 0.0


def test_plain_text_is_not_detected() -> None:
    assert wm.detect(ARTICLE, KEY).verdict == "NOT DETECTED"


def test_embed_then_detect() -> None:
    res = wm.embed(ARTICLE, KEY)
    assert res.replaced > 0
    assert res.eligible == res.replaced + res.already_green + res.no_green_option
    d = wm.detect(res.text, KEY)
    assert d.verdict == "WATERMARKED"
    assert d.z >= wm.Z_WATERMARKED and d.p_value < 1e-6


def test_wrong_key_does_not_detect() -> None:
    marked = wm.embed(ARTICLE, KEY).text
    assert wm.detect(marked, b"wrong-key").z < wm.Z_SUSPECT


def test_embed_preserves_layout_and_case() -> None:
    marked = wm.embed(ARTICLE, KEY).text
    assert marked.count("\n") == ARTICLE.count("\n")
    assert len(wm.tokenize(marked)) == len(wm.tokenize(ARTICLE))
    assert wm._match_case("However", "nevertheless") == "Nevertheless"
    assert wm._match_case("AIM", "goal") == "GOAL"


def test_duplicate_pairs_counted_once() -> None:
    d = wm.detect("the data the data the data " * 5, KEY)
    assert d.scored == 1 and d.duplicates_skipped == 14
    assert d.verdict == "TOO SHORT"


def test_paraphrase_weakens_mark() -> None:
    marked = wm.embed(ARTICLE, KEY).text
    full, n = wm.paraphrase(marked, 1.0, seed=1)
    assert n > 0
    assert wm.detect(full, KEY).z < wm.detect(marked, KEY).z
    same, zero = wm.paraphrase(marked, 0.0)
    assert same == marked and zero == 0


def test_cli_exit_codes(tmp_path: Path, capsys) -> None:
    src = tmp_path / "a.txt"
    out = tmp_path / "b.txt"
    src.write_text(ARTICLE, encoding="utf-8")
    assert wm.main(["embed", str(src), "--key", "k1", "-o", str(out)]) == 0
    assert wm.main(["detect", str(out), "--key", "k1"]) == 2
    assert wm.main(["detect", str(src), "--key", "k1"]) == 0
    capsys.readouterr()
    assert wm.main(["detect", str(out), "--key", "k1", "--json"]) == 2
    data = json.loads(capsys.readouterr().out)
    assert data["verdict"] == "WATERMARKED"
    assert wm.main(["detect", str(tmp_path / "missing.txt"), "--key", "k1"]) == 3
