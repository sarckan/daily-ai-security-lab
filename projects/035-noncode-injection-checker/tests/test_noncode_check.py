import json
import random
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import noncode_check as nc  # noqa: E402

T = "SELECT * FROM users WHERE name = '{name}' AND age > {age} ORDER BY {col}"
SAFE_FILL = {"name": "quote_escape", "age": "int_cast", "col": "allowlist:name,age"}


def verdicts(template, fillers, dialect="standard"):
    return {r.slot: r for r in nc.check(template, fillers, dialect)}


def kinds(sql, dialect="standard"):
    return [t.kind for t in nc.tokenize(sql, dialect)]


# --- lexer -----------------------------------------------------------------

def test_doubled_quote_stays_one_string():
    toks = nc.tokenize("SELECT 'it''s'")
    assert [t.kind for t in toks] == ["KEYWORD", "STRING"]
    assert toks[1].text == "'it''s'"


def test_dash_dash_inside_string_is_not_comment():
    assert kinds("WHERE a = 'x -- y'") == ["KEYWORD", "IDENT", "OP", "STRING"]


def test_negative_number_is_one_literal_after_operator():
    assert kinds("a > -5") == ["IDENT", "OP", "NUMBER"]
    assert kinds("a -5") == ["IDENT", "OP", "NUMBER"]  # binary minus after an identifier


def test_block_and_line_comments():
    assert kinds("SELECT /* hi */ 1 -- tail") == ["KEYWORD", "COMMENT", "NUMBER", "COMMENT"]


def test_backslash_only_escapes_in_backslash_dialect():
    assert kinds(r"'a\'b'", "backslash") == ["STRING"]
    assert kinds(r"'a\'b'", "standard") == ["STRING", "IDENT", "ERROR"]


def test_unterminated_string_is_error():
    assert kinds("'abc") == ["ERROR"]


# --- expected behaviour ----------------------------------------------------

def test_quote_escape_is_safe_for_all_probes():
    r = verdicts(T, SAFE_FILL)["name"]
    assert r.verdict == "SAFE" and r.escaped == 0 and r.blocked == 0


def test_int_cast_is_safe_and_rejects_every_probe():
    r = verdicts(T, SAFE_FILL)["age"]
    assert r.verdict == "SAFE" and r.blocked == len(nc.PROBES)


def test_raw_numeric_position_is_injectable():
    r = verdicts(T, {**SAFE_FILL, "age": "raw"})["age"]
    assert r.verdict == "INJECTABLE"
    assert r.witness == "1 OR 1=1"
    assert "+ KEYWORD:OR" in r.diff


def test_raw_order_by_injectable_allowlist_safe():
    assert verdicts(T, {**SAFE_FILL, "col": "raw"})["col"].verdict == "INJECTABLE"
    assert verdicts(T, SAFE_FILL)["col"].verdict == "SAFE"


def test_raw_string_slot_witness_is_quote_breaker():
    r = verdicts(T, {**SAFE_FILL, "name": "raw"})["name"]
    assert r.verdict == "INJECTABLE"
    assert r.witness == "' OR '1'='1"


def test_witness_reproduces_token_diff():
    r = verdicts(T, {**SAFE_FILL, "name": "raw"})["name"]
    benign, _, _ = nc.fill(T, {"name": "1", "age": "1", "col": "name"}, "name")
    assert r.filled is not None
    assert nc.token_diff(nc.tokenize(benign), nc.tokenize(r.filled)) == r.diff
    assert len(nc.tokenize(r.filled)) > len(nc.tokenize(benign))


def test_broken_escaper_injectable_under_backslash_dialect():
    t = "SELECT id FROM notes WHERE title = '{t}'"
    assert verdicts(t, {"t": "broken_backslash"}, "backslash")["t"].verdict == "INJECTABLE"
    assert verdicts(t, {"t": "backslash_escape"}, "backslash")["t"].verdict == "SAFE"


def test_quote_doubling_alone_fails_in_backslash_dialect():
    t = "SELECT id FROM notes WHERE title = '{t}'"
    assert verdicts(t, {"t": "quote_escape"}, "standard")["t"].verdict == "SAFE"
    assert verdicts(t, {"t": "quote_escape"}, "backslash")["t"].verdict == "INJECTABLE"


def test_random_strings_never_change_token_count_with_quote_escape():
    rng = random.Random(35)
    alphabet = "abc' \"-*/;=()\\1\n%_"
    base = len(nc.tokenize("SELECT * FROM t WHERE a = '1' AND b = 2"))
    for _ in range(500):
        s = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 20)))
        q = "SELECT * FROM t WHERE a = '" + s.replace("'", "''") + "' AND b = 2"
        assert len(nc.tokenize(q)) == base, s


# --- input handling and CLI ------------------------------------------------

def test_missing_filler_and_unknown_filler_raise():
    with pytest.raises(ValueError):
        nc.check(T, {"name": "raw"})
    with pytest.raises(ValueError):
        nc.check(T, {**SAFE_FILL, "age": "magic"})


def test_cli_exit_codes(capsys):
    ex = ROOT / "examples"
    assert nc.main([str(ex / "users_query.spec")]) == 1
    assert "2/3 slots INJECTABLE" in capsys.readouterr().out
    assert nc.main([str(ex / "users_query_fixed.spec")]) == 0
    assert nc.main([str(ex / "mysql_escape.spec")]) == 1
    assert nc.main([str(ex / "nope.spec")]) == 2


def test_cli_template_and_json(capsys):
    code = nc.main(["--template", "SELECT 1 WHERE a = {a}", "--slot", "a=int_cast", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert code == 0 and data[0]["verdict"] == "SAFE"
