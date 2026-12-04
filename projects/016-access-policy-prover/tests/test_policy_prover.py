import json
import sys
from pathlib import Path

import pytest
import z3

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import policy_prover as pp  # noqa: E402


def _run(policy: list[dict], forbid: list[dict]) -> dict[str, pp.Finding]:
    findings = pp.prove(pp.load_policy({"Statement": policy}), pp.load_properties({"forbid": forbid}))
    return {f.name: f for f in findings}


def test_glob_matches_prefix_and_middle():
    s = z3.String("s")
    solver = z3.Solver()
    solver.add(z3.InRe(s, pp.glob_to_re("arn:*:bucket/*")), s == "arn:aws:bucket/x")
    assert solver.check() == z3.sat
    solver = z3.Solver()
    solver.add(z3.InRe(s, pp.glob_to_re("s3:Get*")), s == "s3:PutObject")
    assert solver.check() == z3.unsat


def test_deny_overrides_allow_and_property_is_proved():
    res = _run(
        [{"Effect": "Allow", "Action": "*", "Resource": "*"},
         {"Effect": "Deny", "Action": "s3:Delete*", "Resource": "backups/*"}],
        [{"name": "no-delete", "action": "s3:DeleteObject", "resource": "backups/*"}],
    )
    assert res["no-delete"].kind == "PROVED"


def test_violation_has_concrete_counterexample():
    res = _run(
        [{"Sid": "Wide", "Effect": "Allow", "Principal": "role/dev*", "Action": "s3:*", "Resource": "*"}],
        [{"name": "no-dev-writes", "principal": "role/dev*", "action": "s3:Put*"}],
    )
    f = res["no-dev-writes"]
    assert f.kind == "VIOLATED"
    ce = f.counterexample
    assert ce["principal"].startswith("role/dev")
    assert ce["action"].startswith("s3:Put")
    assert ce["allowed_by"] == ["Wide"]


def test_mfa_condition_is_respected():
    res = _run(
        [{"Effect": "Allow", "Principal": "admin", "Action": "*", "Resource": "*",
          "Condition": {"MFA": True}}],
        [{"name": "mfa", "action": "iam:*", "mfa": False}],
    )
    assert res["mfa"].kind == "PROVED"


def test_source_ip_condition_and_outside_property():
    policy = [{"Effect": "Allow", "Principal": "ci", "Action": "put", "Resource": "*",
               "Condition": {"SourceIp": "10.0.0.0/8"}}]
    assert _run(policy, [{"name": "p", "outside_ip": "10.0.0.0/8"}])["p"].kind == "PROVED"
    f = _run(policy, [{"name": "p", "outside_ip": "10.1.0.0/16"}])["p"]
    assert f.kind == "VIOLATED"
    ip = f.counterexample["source_ip"]
    assert ip.startswith("10.") and not ip.startswith("10.1.")


def test_dead_and_redundant_statements():
    res = _run(
        [{"Sid": "Broad", "Effect": "Allow", "Action": "s3:Put*", "Resource": "b/*"},
         {"Sid": "Narrow", "Effect": "Allow", "Action": "s3:PutObject", "Resource": "b/x/*"},
         {"Sid": "Doomed", "Effect": "Allow", "Action": "s3:DeleteObject", "Resource": "b/*"},
         {"Effect": "Deny", "Action": "s3:Delete*", "Resource": "*"}],
        [],
    )
    assert res["Narrow"].kind == "REDUNDANT"
    assert res["Doomed"].kind == "DEAD"
    assert "Broad" not in res


def test_bad_effect_rejected():
    with pytest.raises(ValueError):
        pp.load_policy({"Statement": [{"Effect": "Maybe", "Action": "*"}]})


def test_demo_cli_exit_code_and_summary(capsys):
    assert pp.main(["--demo"]) == 1
    out = capsys.readouterr().out
    assert "VIOLATED  devs-no-backups" in out
    assert "3 proved, 1 violated, 1 dead, 1 redundant" in out


def test_cli_files_json_and_missing(tmp_path, capsys):
    pol = tmp_path / "p.json"
    props = tmp_path / "q.json"
    pol.write_text(json.dumps({"Statement": [{"Effect": "Allow", "Action": "read", "Resource": "*"}]}))
    props.write_text(json.dumps({"forbid": [{"name": "no-write", "action": "write"}]}))
    assert pp.main([str(pol), str(props), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data[0]["kind"] == "PROVED"
    assert pp.main([str(tmp_path / "nope.json"), str(props)]) == 2
