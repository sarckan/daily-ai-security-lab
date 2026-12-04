# 016 · Access Policy Prover

▶ **Watch the 30-second demo:** [demo.mp4](demo.mp4)

**Category:** Security · **Language:** Python 3.11+ · **Dependency:** [`z3-solver`](https://pypi.org/project/z3-solver/)

Proves (or refutes) security properties of an IAM-style access policy with the Z3 SMT solver. Instead of testing a few sample requests, it asks Z3 whether **any** request (any principal, action, resource, MFA state and source IP) can break a rule like "nobody may delete backups". If the answer is no, the property is proved for every possible request. If yes, you get a concrete counterexample and the statement that let it through. It also finds Allow statements that can never take effect (dead) or add nothing (redundant).

This is a small, practical example of the formal-verification ideas from my PhD research, applied to everyday cloud config.

## Why it matters

Access policies grow by copy-paste: a `role/dev*` here, an `s3:*` there, a Deny added later to patch a hole. Reviewing them by eye, or with a handful of unit-test requests, misses the one combination nobody thought of. Wildcards make the request space effectively infinite, which is exactly where a solver beats testing: an UNSAT result is a proof, not a sample.

## How it works

1. **Load the policy.** Each statement has `Effect` (Allow/Deny), `Principal`, `Action`, `Resource` (strings or lists, `*` wildcards anywhere) and optional `Condition` with `MFA` (true/false) and `SourceIp` (CIDRs).
2. **Encode it as logic.** A symbolic request has three Z3 strings, a Boolean `mfa` and a 32-bit `source_ip`. Every wildcard becomes a Z3 regular expression, every CIDR a bit-mask test. `allowed = (some Allow matches) AND NOT (any Deny matches)`, so Deny always wins.
3. **Check each property.** A property in the `forbid` list describes requests that must never be allowed (fields `principal`, `action`, `resource`, `mfa`, `outside_ip`). The prover asks Z3 for `allowed AND matches(property)`:
   - `UNSAT` → `PROVED`: holds for every possible request.
   - `SAT` → `VIOLATED`: a counterexample is printed. To keep it readable, the prover tries readable values from the policy first (e.g. `role/dev`, `s3:GetObject`, `.../backups/example`) and lists the Allow statements that matched.
4. **Find useless statements.**
   - `DEAD`: `matches(stmt) AND NOT any Deny` is UNSAT, so every request it matches is denied.
   - `REDUNDANT`: `matches(stmt) AND NOT any other Allow` is UNSAT, so other Allows already cover it.

Exit codes: `0` all properties proved, `1` at least one property VIOLATED, `2` file not found.

## How to run

```bash
cd projects/016-access-policy-prover
pip install -r requirements.txt
python policy_prover.py --demo
python policy_prover.py examples/policy.json examples/properties.json --json
python -m pytest -q
```

`--demo` runs the built-in storage policy (the same one as in `examples/`): public reads, an over-broad developer rule, admin access with MFA, CI uploads from the internal network, and a Deny that makes backups immutable.

## Example output

`python policy_prover.py --demo`

```
PROVED    backups-immutable: holds for every possible request
PROVED    iam-needs-mfa: holds for every possible request
PROVED    ci-only-internal: holds for every possible request
VIOLATED  devs-no-backups: a forbidden request is allowed
          principal=role/dev action=s3:GetObject
          resource=arn:aws:s3:::backups/example
          mfa=False ip=0.0.0.0 allowed_by=DevAll
REDUNDANT CiNightly: fully covered by other Allow statements
DEAD      CleanupOld: every request it matches is denied
7 statements: 3 proved, 1 violated, 1 dead, 1 redundant
```

`DevAll` (`role/dev*`, `s3:*`, `arn:aws:s3:::*`) quietly lets developers read backups, `CiNightly` is already covered by `CiBackup`, and `CleanupOld` can never work because the immutability Deny wins.

## Limitations & ideas

- A simplified model of IAM, not the full AWS evaluation logic: no `NotAction`/`NotResource`, permission boundaries, SCPs, resource policies, `?` wildcards, policy variables or case-insensitive actions. Only two condition keys (MFA, source IP).
- Wildcard string constraints can be slow for Z3 on very large policies; split big policies per service.
- Counterexamples are one witness each, not every way to break the property.
- Ideas: more condition keys (time, tags), "what changed" diffing between two policy versions (prove the new one is no more permissive), and a pre-commit hook that blocks a policy change when a property goes from PROVED to VIOLATED.
