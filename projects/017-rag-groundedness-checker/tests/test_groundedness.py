import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import groundedness as g  # noqa: E402

CTX = "The API rate limit is 100 requests per minute. Tokens expire after 15 minutes and are not reusable."


def verdict(answer: str, context: str = CTX) -> g.SentenceResult:
    return g.check(answer, context).sentences[0]


def test_split_sentences():
    assert g.split_sentences("One. Two! Three?") == ["One.", "Two!", "Three?"]
    assert g.split_sentences("   ") == []


def test_verbatim_claim_is_supported():
    r = verdict("The API rate limit is 100 requests per minute.")
    assert r.verdict == "SUPPORTED" and r.support == 1.0 and not r.flags


def test_changed_number_is_contradicted():
    r = verdict("The API rate limit is 500 requests per minute.")
    assert r.verdict == "CONTRADICTED"
    assert any(f.startswith("NUMBER_MISMATCH") and "500" in f for f in r.flags)


def test_negation_flip_is_contradicted():
    r = verdict("Tokens are reusable.")
    assert r.verdict == "CONTRADICTED"
    assert any(f.startswith("NEGATION_FLIP") for f in r.flags)


def test_unrelated_claim_is_unsupported_with_entity():
    r = verdict("The service runs on Kubernetes in Frankfurt.")
    assert r.verdict == "UNSUPPORTED"
    assert any("Kubernetes" in f and "Frankfurt" in f for f in r.flags)


def test_clause_level_evidence():
    r = verdict("Tokens expire after 15 minutes.")
    assert r.verdict == "SUPPORTED"
    assert r.evidence == "Tokens expire after 15 minutes"


def test_number_normalisation():
    assert g.numbers("1,000 users and 2.5%") == {"1000", "2.5"}


def test_demo_report_matches_readme():
    rep = g.check(g.DEMO_ANSWER, g.DEMO_CONTEXT)
    assert [s.verdict for s in rep.sentences] == [
        "SUPPORTED", "SUPPORTED", "CONTRADICTED", "PARTIAL", "CONTRADICTED", "UNSUPPORTED"]
    assert rep.score == 42


def test_empty_answer_scores_100():
    assert g.check("", CTX).score == 100


def test_cli_exit_codes(tmp_path, capsys):
    ctx, ans = tmp_path / "c.txt", tmp_path / "a.txt"
    ctx.write_text(CTX)
    ans.write_text("Tokens expire after 15 minutes.")
    assert g.main(["--context", str(ctx), "--answer", str(ans)]) == 0
    capsys.readouterr()
    ans.write_text("Tokens expire after 60 minutes.")
    assert g.main(["--context", str(ctx), "--answer", str(ans), "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["counts"]["CONTRADICTED"] == 1
    assert g.main(["--context", str(tmp_path / "missing.txt"), "--answer", str(ans)]) == 2


def test_cli_json(capsys):
    assert g.main(["--demo", "--json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["score"] == 42 and data["counts"]["CONTRADICTED"] == 2
