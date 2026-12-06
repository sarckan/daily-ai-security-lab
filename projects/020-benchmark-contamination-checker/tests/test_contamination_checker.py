"""Tests for the Benchmark Contamination Checker."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import contamination_checker as cc  # noqa: E402

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"

ITEM = ("The quick brown fox jumps over the lazy dog while the farmer counts seventeen "
        "sheep near the old red barn at the edge of the quiet village every single morning.")
OTHER = ("Gradient descent updates each parameter in the direction that lowers the loss, "
         "using a learning rate that controls how large every step is during training.")


def index(*texts: str, n: int = cc.NGRAM) -> cc.CorpusIndex:
    return cc.CorpusIndex([(f"doc{i}", t) for i, t in enumerate(texts)], n)


def test_normalize_strips_case_punctuation_and_whitespace() -> None:
    assert cc.normalize("  Hello,   WORLD!\n(it's)  e=mc² ") == ["hello", "world", "it", "s", "e", "mc2"]


def test_minhash_is_deterministic_and_estimates_jaccard() -> None:
    w = cc.normalize(ITEM)
    assert cc.minhash(w) == cc.minhash(list(w))
    assert cc.jaccard_est(cc.minhash(w), cc.minhash(w)) == 1.0
    assert cc.jaccard_est(cc.minhash(w), cc.minhash(cc.normalize(OTHER))) < 0.1


def test_verbatim_copy_is_contaminated() -> None:
    r = index("Some preamble. " + ITEM.upper() + " Some trailing text.", OTHER).check("a", ITEM)
    assert r.label == "CONTAMINATED"
    assert r.overlap == 1.0
    assert r.longest_run == len(cc.normalize(ITEM))
    assert r.source == "doc0"


def test_unrelated_item_is_clean() -> None:
    r = index(OTHER).check("a", ITEM)
    assert r.label == "CLEAN" and r.overlap == 0.0 and r.source is None


def test_single_shared_ngram_is_partial() -> None:
    words = cc.normalize(ITEM)
    leak = " ".join(words[:13])
    r = index(OTHER + " " + leak).check("a", ITEM + " " + OTHER[:40])
    assert r.label == "PARTIAL"
    assert 0 < r.overlap < cc.OVERLAP_HIGH


def test_long_exact_run_below_n_is_partial() -> None:
    words = cc.normalize(ITEM)
    r = index(" ".join(words[:11]) + " unrelated tail words here").check("a", ITEM)
    assert r.overlap == 0.0 and r.longest_run == 11
    assert r.label == "PARTIAL"


def test_configurable_ngram_size() -> None:
    words = cc.normalize(ITEM)
    corpus = " ".join(words[:6])
    assert index(corpus).check("a", ITEM).overlap == 0.0
    assert index(corpus, n=5).check("a", ITEM).overlap > 0


def test_short_item_matches_as_whole_run() -> None:
    r = index("the capital of france is paris and it is big").check("s", "Capital of France?")
    assert r.overlap == 1.0 and r.label == "CONTAMINATED"


def test_summary_rate_and_clean_subset_score() -> None:
    res = [cc.ItemResult("a", "CONTAMINATED", 1, 20, 0.9, "d", True),
           cc.ItemResult("b", "PARTIAL", 0.1, 13, 0.3, "d", True),
           cc.ItemResult("c", "CLEAN", 0, 2, 0.0, None, True),
           cc.ItemResult("d", "CLEAN", 0, 2, 0.0, None, False)]
    s = cc.summary(res, max_rate=0.5)
    assert s["rate"] == 0.5 and s["verdict"] == "PASS"
    assert s["score_all"] == 0.75 and s["score_clean"] == 0.5
    assert cc.summary(res, max_rate=0.4)["verdict"] == "FAIL"


def test_load_corpus_splits_txt_paragraphs_and_jsonl(tmp_path: Path) -> None:
    (tmp_path / "a.txt").write_text("para one\n\n\npara two\n")
    (tmp_path / "b.jsonl").write_text('{"id": "x", "text": "hello"}\n\n{"text": "bye"}\n')
    names = [n for n, _ in cc.load_corpus(tmp_path)]
    assert names == ["a.txt#p1", "a.txt#p2", "b.jsonl:x", "b.jsonl:2"]


def test_example_run(capsys: pytest.CaptureFixture[str]) -> None:
    code = cc.main([str(EXAMPLES / "eval.jsonl"), str(EXAMPLES / "corpus")])
    out = capsys.readouterr().out
    assert code == 1
    assert "2 contaminated + 1 partial = 3/8 items (38%)" in out
    assert "88% on all 8 items -> 80% on the 5 clean items" in out


def test_example_labels_and_json(capsys: pytest.CaptureFixture[str]) -> None:
    cc.main([str(EXAMPLES / "eval.jsonl"), str(EXAMPLES / "corpus"), "--json"])
    data = json.loads(capsys.readouterr().out)
    labels = {r["id"]: r["label"] for r in data["results"]}
    assert labels == {"q1": "CLEAN", "q2": "CLEAN", "q3": "CONTAMINATED", "q4": "CLEAN",
                      "q5": "CLEAN", "q6": "CONTAMINATED", "q7": "CLEAN", "q8": "PARTIAL"}
    assert data["summary"]["verdict"] == "FAIL"


def test_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    ev = tmp_path / "e.jsonl"
    ev.write_text(json.dumps({"id": "1", "text": ITEM}) + "\n")
    corpus = tmp_path / "c.txt"
    corpus.write_text(OTHER)
    assert cc.main([str(ev), str(corpus)]) == 0
    assert cc.main([str(tmp_path / "missing.jsonl"), str(corpus)]) == 2
    ev.write_text('{"id": "1"}\n')
    assert cc.main([str(ev), str(corpus)]) == 2
    ev.write_text("not json\n")
    assert cc.main([str(ev), str(corpus)]) == 2
    capsys.readouterr()
