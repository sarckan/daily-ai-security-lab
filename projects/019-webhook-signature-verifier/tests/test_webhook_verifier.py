"""Tests for the Webhook Signature Verifier. Secrets are built at runtime."""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import webhook_verifier as wv  # noqa: E402

NOW = 1_796_900_000
BODY = b'{"event":"payment.succeeded","amount":4200}'
EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "requests.json"


@pytest.fixture
def keys() -> tuple[str, str]:
    return secrets.token_hex(16), secrets.token_hex(16)


def verifier(keys: tuple[str, str], **kw: int) -> wv.Verifier:
    return wv.Verifier(list(keys), **kw)


def test_mac_matches_reference(keys):
    expected = hmac.new(keys[0].encode(), b"123." + BODY, hashlib.sha256).hexdigest()
    assert wv.mac(keys[0], 123, BODY) == expected


@pytest.mark.parametrize("signer, scheme", [(wv.sign_v1, "t/v1"), (wv.sign_sha256, "sha256")])
def test_valid_both_schemes(keys, signer, scheme):
    r = verifier(keys).verify(signer(keys[0], BODY, NOW - 30), BODY, NOW)
    assert r.valid and r.scheme == scheme and r.secret_index == 1 and r.naive_accepts


def test_rotation_previous_secret_accepted(keys):
    r = verifier(keys).verify(wv.sign_v1(keys[1], BODY, NOW), BODY, NOW)
    assert r.valid and r.secret_index == 2 and "rotation" in r.detail


def test_multiple_v1_values_any_may_match(keys):
    good = wv.mac(keys[0], NOW, BODY)
    header = {"Webhook-Signature": f"t={NOW},v1={'0' * 64},v1={good}"}
    assert verifier(keys).verify(header, BODY, NOW).valid


def test_header_names_are_case_insensitive(keys):
    h = {k.upper(): v for k, v in wv.sign_sha256(keys[0], BODY, NOW).items()}
    assert verifier(keys).verify(h, BODY, NOW).valid


def test_tampered_body_is_bad_signature(keys):
    r = verifier(keys).verify(wv.sign_v1(keys[0], BODY, NOW), BODY.replace(b"4200", b"9900"), NOW)
    assert r.reason == "BAD_SIGNATURE" and not r.naive_accepts


def test_unknown_secret_is_bad_signature(keys):
    r = verifier(keys).verify(wv.sign_v1(secrets.token_hex(16), BODY, NOW), BODY, NOW)
    assert r.reason == "BAD_SIGNATURE"


def test_moving_the_timestamp_breaks_the_mac(keys):
    sig = wv.mac(keys[0], NOW - 900, BODY)  # old capture, attacker rewrites t=
    r = verifier(keys).verify({"Webhook-Signature": f"t={NOW},v1={sig}"}, BODY, NOW)
    assert r.reason == "BAD_SIGNATURE"


def test_replay_rejected_but_naive_accepts(keys):
    v = verifier(keys)
    h = wv.sign_v1(keys[0], BODY, NOW)
    assert v.verify(h, BODY, NOW, "a").valid
    r = v.verify(h, BODY, NOW + 5, "b")
    assert r.reason == "REPLAY" and "(a)" in r.detail and r.naive_accepts


def test_bad_signature_does_not_poison_replay_cache(keys):
    v = verifier(keys)
    h = wv.sign_v1(keys[0], BODY, NOW)
    assert v.verify(h, b"other", NOW).reason == "BAD_SIGNATURE"
    assert v.verify(h, BODY, NOW).valid


@pytest.mark.parametrize("offset, reason", [
    (-301, "STALE_TIMESTAMP"), (-300, "VALID"), (60, "VALID"), (61, "FUTURE_TIMESTAMP")])
def test_timestamp_window_edges(keys, offset, reason):
    r = verifier(keys).verify(wv.sign_v1(keys[0], BODY, NOW + offset), BODY, NOW)
    assert r.reason == reason


def test_stale_is_accepted_by_naive_check(keys):
    r = verifier(keys).verify(wv.sign_v1(keys[0], BODY, NOW - 900), BODY, NOW)
    assert r.reason == "STALE_TIMESTAMP" and r.naive_accepts


@pytest.mark.parametrize("headers, reason", [
    ({}, "MISSING_HEADER"),
    ({"Webhook-Signature": "t=abc,v1=" + "a" * 64}, "MALFORMED_HEADER"),
    ({"Webhook-Signature": f"t={NOW}"}, "MALFORMED_HEADER"),
    ({"Webhook-Signature": f"t={NOW},v1=xyz"}, "MALFORMED_HEADER"),
    ({"Webhook-Signature": "garbage"}, "MALFORMED_HEADER"),
    ({"X-Signature-256": "sha1=" + "a" * 64, "Webhook-Timestamp": str(NOW)}, "MALFORMED_HEADER"),
    ({"X-Signature-256": "sha256=" + "a" * 64}, "MISSING_TIMESTAMP"),
    ({"X-Signature-256": "sha256=" + "a" * 64, "Webhook-Timestamp": "soon"}, "MALFORMED_HEADER"),
])
def test_header_problems(keys, headers, reason):
    r = verifier(keys).verify(headers, BODY, NOW)
    assert r.reason == reason and not r.valid and not r.naive_accepts


def test_unknown_keys_ignored(keys):
    h = wv.sign_v1(keys[0], BODY, NOW)
    h["Webhook-Signature"] += ",v0=legacy"
    assert verifier(keys).verify(h, BODY, NOW).valid


def test_replay_cache_is_bounded_and_expires(keys):
    v = verifier(keys, cache_size=3)
    for i in range(5):
        assert v.verify(wv.sign_v1(keys[0], BODY + bytes([i]), NOW), BODY + bytes([i]), NOW).valid
    assert len(v._seen) == 3
    later = NOW + 1000
    assert v.verify(wv.sign_v1(keys[0], BODY, later), BODY, later).valid
    assert len(v._seen) == 1  # entries older than the window were dropped


def test_empty_secret_rejected():
    with pytest.raises(ValueError):
        wv.Verifier([""])


def test_example_file_verdicts():
    _, verdicts = wv.verify_file(EXAMPLE, NOW)
    assert [r.reason for r in verdicts] == [
        "VALID", "VALID", "VALID", "REPLAY", "BAD_SIGNATURE", "STALE_TIMESTAMP",
        "FUTURE_TIMESTAMP", "BAD_SIGNATURE", "MISSING_TIMESTAMP", "MALFORMED_HEADER",
        "MISSING_HEADER"]
    assert sum(r.naive_accepts and not r.valid for r in verdicts) == 3


def test_cli_exit_codes_and_json(tmp_path, keys, capsys):
    assert wv.main([str(EXAMPLE), "--now", str(NOW)]) == 1
    assert "Result: 3 valid, 8 rejected" in capsys.readouterr().out
    good = tmp_path / "ok.json"
    good.write_text(json.dumps({"secrets": [keys[0]], "requests": [
        {"id": "x", "headers": wv.sign_v1(keys[0], BODY, NOW), "body": BODY.decode()}]}))
    assert wv.main([str(good), "--now", str(NOW), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["valid"] == 1
    assert wv.main([str(good), "--now", str(NOW), "--secret", keys[1]]) == 1
    assert wv.main([str(tmp_path / "missing.json")]) == 2
