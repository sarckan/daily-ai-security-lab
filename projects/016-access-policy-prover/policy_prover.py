"""Access Policy Prover: prove (or refute) security properties of an IAM-style policy with Z3.

A policy is a list of Allow/Deny statements over (principal, action, resource) with
optional conditions (MFA present, source IP in CIDR ranges). A request is allowed
when at least one Allow statement matches and no Deny statement matches.

Instead of testing a handful of sample requests, the prover encodes the policy as
logical formulas and asks Z3 whether *any* request can break a property. UNSAT means
the property holds for every possible request; SAT comes with a concrete counterexample.
It also finds Allow statements that can never take effect (dead) or add nothing (redundant).
"""

from __future__ import annotations

import argparse
import ipaddress
import itertools
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import z3

FIELDS = ("principal", "action", "resource")


@dataclass
class Statement:
    sid: str
    effect: str  # "Allow" | "Deny"
    principal: list[str]
    action: list[str]
    resource: list[str]
    mfa: bool | None = None  # True: MFA required; False: only without MFA
    source_ip: list[str] = field(default_factory=list)  # CIDRs, empty = any


@dataclass
class Property:
    """'No request matching this shape may be allowed.'"""

    name: str
    principal: list[str]
    action: list[str]
    resource: list[str]
    mfa: bool | None = None
    outside_ip: list[str] = field(default_factory=list)  # source IP NOT in these CIDRs


@dataclass
class Finding:
    kind: str  # VIOLATED | PROVED | DEAD | REDUNDANT
    name: str
    detail: str
    counterexample: dict[str, Any] | None = None


def _as_list(value: Any) -> list[str]:
    return [value] if isinstance(value, str) else list(value)


def load_policy(data: dict[str, Any]) -> list[Statement]:
    out = []
    for i, st in enumerate(data["Statement"], 1):
        effect = st["Effect"]
        if effect not in ("Allow", "Deny"):
            raise ValueError(f"statement {i}: Effect must be Allow or Deny")
        cond = st.get("Condition", {})
        out.append(Statement(
            sid=st.get("Sid", f"S{i}"), effect=effect,
            principal=_as_list(st.get("Principal", "*")),
            action=_as_list(st["Action"]), resource=_as_list(st.get("Resource", "*")),
            mfa=cond.get("MFA"), source_ip=_as_list(cond.get("SourceIp", [])),
        ))
    return out


def load_properties(data: dict[str, Any]) -> list[Property]:
    return [Property(
        name=p["name"], principal=_as_list(p.get("principal", "*")),
        action=_as_list(p.get("action", "*")), resource=_as_list(p.get("resource", "*")),
        mfa=p.get("mfa"), outside_ip=_as_list(p.get("outside_ip", [])),
    ) for p in data["forbid"]]


def glob_to_re(pattern: str) -> z3.ReRef:
    """'*' matches any string; everything else is literal (case-sensitive)."""
    parts = pattern.split("*")
    any_str = z3.Star(z3.AllChar(z3.ReSort(z3.StringSort())))
    pieces: list[z3.ReRef] = []
    for i, part in enumerate(parts):
        if i:
            pieces.append(any_str)
        if part:
            pieces.append(z3.Re(part))
    if not pieces:
        return z3.Re("")
    return pieces[0] if len(pieces) == 1 else z3.Concat(*pieces)


class Request:
    """Symbolic request: three strings, an MFA flag and a 32-bit IPv4 address."""

    def __init__(self) -> None:
        self.principal = z3.String("principal")
        self.action = z3.String("action")
        self.resource = z3.String("resource")
        self.mfa = z3.Bool("mfa")
        self.ip = z3.BitVec("source_ip", 32)


def in_cidrs(ip: z3.BitVecRef, cidrs: list[str]) -> z3.BoolRef:
    terms = []
    for c in cidrs:
        net = ipaddress.IPv4Network(c, strict=False)
        mask = int(net.netmask)
        terms.append(ip & mask == int(net.network_address))
    return z3.Or(*terms) if terms else z3.BoolVal(False)


def matches(req: Request, st: Statement | Property) -> z3.BoolRef:
    conds = [z3.Or(*(z3.InRe(getattr(req, f), glob_to_re(p)) for p in getattr(st, f)))
             for f in FIELDS]
    if st.mfa is not None:
        conds.append(req.mfa == st.mfa)
    if isinstance(st, Statement) and st.source_ip:
        conds.append(in_cidrs(req.ip, st.source_ip))
    if isinstance(st, Property) and st.outside_ip:
        conds.append(z3.Not(in_cidrs(req.ip, st.outside_ip)))
    return z3.And(*conds)


def allowed(req: Request, policy: list[Statement]) -> z3.BoolRef:
    allows = [matches(req, s) for s in policy if s.effect == "Allow"]
    denies = [matches(req, s) for s in policy if s.effect == "Deny"]
    return z3.And(z3.Or(*allows) if allows else z3.BoolVal(False),
                  z3.Not(z3.Or(*denies)) if denies else z3.BoolVal(True))


def _fill(pattern: str) -> str:
    """Turn a wildcard into a readable sample: '.../*' -> '.../example', 'x*' -> 'x'."""
    return re.sub(r"(?<=/)\*", "example", pattern).replace("*", "")


def _candidates(policy: list[Statement], props: list[Property], f: str) -> list[str]:
    """Readable values to try: literals first, then filled-in wildcards."""
    pats = [p for s in [*policy, *props] for p in getattr(s, f)]
    lits = [p for p in pats if "*" not in p]
    filled = [_fill(p) for p in pats if "*" in p and p != "*"]
    return list(dict.fromkeys(v for v in lits + filled if v))


def counterexample(constraints: list[z3.BoolRef], req: Request, policy: list[Statement],
                   props: list[Property], max_tries: int = 5000) -> dict[str, Any] | None:
    """Find a SAT request whose strings are readable values taken from the policy.

    With the three strings fixed, every regex test is concrete, so each check is fast.
    Falls back to Z3's own (possibly odd-looking) strings if no combination fits.
    """
    solver = z3.Solver()
    solver.set("timeout", 2000)
    solver.add(*constraints)
    combos = itertools.product(*(_candidates(policy, props, f) for f in FIELDS))
    model = None
    for combo in itertools.islice(combos, max_tries):
        solver.push()
        solver.add(*(getattr(req, f) == z3.StringVal(v) for f, v in zip(FIELDS, combo)))
        if solver.check() == z3.sat:
            model = solver.model()
            break
        solver.pop()
    if model is None:
        solver.set("timeout", 30000)
        if solver.check() != z3.sat:
            return None
        model = solver.model()
    ev = lambda e: model.eval(e, model_completion=True)  # noqa: E731
    ce: dict[str, Any] = {f: ev(getattr(req, f)).as_string() for f in FIELDS}
    ce["mfa"] = z3.is_true(ev(req.mfa))
    ce["source_ip"] = str(ipaddress.IPv4Address(ev(req.ip).as_long()))
    ce["allowed_by"] = [s.sid for s in policy
                        if s.effect == "Allow" and z3.is_true(ev(matches(req, s)))]
    return ce


def prove(policy: list[Statement], props: list[Property]) -> list[Finding]:
    req = Request()
    findings: list[Finding] = []
    for p in props:
        goal = [allowed(req, policy), matches(req, p)]
        s = z3.Solver()
        s.add(*goal)
        if s.check() == z3.sat:
            ce = counterexample(goal, req, policy, props)
            findings.append(Finding("VIOLATED", p.name, "a forbidden request is allowed", ce))
        else:
            findings.append(Finding("PROVED", p.name, "holds for every possible request"))

    denies = [matches(req, s) for s in policy if s.effect == "Deny"]
    allows = [s for s in policy if s.effect == "Allow"]
    for st in allows:
        s = z3.Solver()
        s.add(matches(req, st), *(z3.Not(d) for d in denies))
        if s.check() == z3.unsat:
            findings.append(Finding("DEAD", st.sid, "every request it matches is denied"))
            continue
        others = [matches(req, o) for o in allows if o is not st]
        s = z3.Solver()
        s.add(matches(req, st), z3.Not(z3.Or(*others)) if others else z3.BoolVal(True))
        if s.check() == z3.unsat:
            findings.append(Finding("REDUNDANT", st.sid, "fully covered by other Allow statements"))
    return findings


def format_report(findings: list[Finding], n_statements: int) -> str:
    lines = []
    for f in findings:
        lines.append(f"{f.kind:<9} {f.name}: {f.detail}")
        if f.counterexample:
            ce = f.counterexample
            lines.append(f"          principal={ce['principal']} action={ce['action']}")
            lines.append(f"          resource={ce['resource']}")
            lines.append(f"          mfa={ce['mfa']} ip={ce['source_ip']} "
                         f"allowed_by={','.join(ce['allowed_by'])}")
    count = {k: sum(f.kind == k for f in findings) for k in ("PROVED", "VIOLATED", "DEAD", "REDUNDANT")}
    lines.append(f"{n_statements} statements: {count['PROVED']} proved, {count['VIOLATED']} violated, "
                 f"{count['DEAD']} dead, {count['REDUNDANT']} redundant")
    return "\n".join(lines)


DEMO_POLICY: dict[str, Any] = {"Statement": [
    {"Sid": "PublicRead", "Effect": "Allow", "Principal": "*",
     "Action": "s3:GetObject", "Resource": "arn:aws:s3:::web/public/*"},
    {"Sid": "DevAll", "Effect": "Allow", "Principal": "role/dev*",
     "Action": "s3:*", "Resource": "arn:aws:s3:::*"},
    {"Sid": "AdminMfa", "Effect": "Allow", "Principal": "role/admin",
     "Action": "*", "Resource": "*", "Condition": {"MFA": True}},
    {"Sid": "CiBackup", "Effect": "Allow", "Principal": "role/ci", "Action": "s3:PutObject",
     "Resource": "arn:aws:s3:::backups/*", "Condition": {"SourceIp": "10.0.0.0/8"}},
    {"Sid": "CiNightly", "Effect": "Allow", "Principal": "role/ci", "Action": "s3:PutObject",
     "Resource": "arn:aws:s3:::backups/nightly/*", "Condition": {"SourceIp": "10.0.0.0/8"}},
    {"Sid": "CleanupOld", "Effect": "Allow", "Principal": "role/ops",
     "Action": "s3:DeleteObject", "Resource": "arn:aws:s3:::backups/old/*"},
    {"Sid": "ImmutableBackups", "Effect": "Deny", "Principal": "*",
     "Action": "s3:Delete*", "Resource": "arn:aws:s3:::backups/*"},
]}

DEMO_PROPERTIES: dict[str, Any] = {"forbid": [
    {"name": "backups-immutable", "action": "s3:Delete*", "resource": "arn:aws:s3:::backups/*"},
    {"name": "iam-needs-mfa", "action": "iam:*", "mfa": False},
    {"name": "ci-only-internal", "principal": "role/ci", "action": "s3:Put*", "outside_ip": "10.0.0.0/8"},
    {"name": "devs-no-backups", "principal": "role/dev*", "resource": "arn:aws:s3:::backups/*"},
]}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Prove security properties of an access policy with Z3.")
    ap.add_argument("policy", nargs="?", type=Path, help="policy JSON file")
    ap.add_argument("properties", nargs="?", type=Path, help="properties JSON file")
    ap.add_argument("--demo", action="store_true", help="run on the built-in example policy")
    ap.add_argument("--json", action="store_true", help="print findings as JSON")
    args = ap.parse_args(argv)
    if args.demo:
        pol_data, prop_data = DEMO_POLICY, DEMO_PROPERTIES
    elif args.policy and args.properties:
        try:
            pol_data = json.loads(args.policy.read_text())
            prop_data = json.loads(args.properties.read_text())
        except FileNotFoundError as exc:
            print(f"error: {exc.filename} not found", file=sys.stderr)
            return 2
    else:
        ap.error("give POLICY and PROPERTIES files, or --demo")
    policy = load_policy(pol_data)
    findings = prove(policy, load_properties(prop_data))
    if args.json:
        print(json.dumps([f.__dict__ for f in findings], indent=2))
    else:
        print(format_report(findings, len(policy)))
    return 1 if any(f.kind == "VIOLATED" for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
