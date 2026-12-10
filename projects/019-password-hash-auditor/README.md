# 019 · Password Hash Auditor

▶ **Watch the 30-second demo:** [demo.mp4](demo.mp4)

**Category:** Security · **Language:** Python 3.11+ · **Dependencies:** none (standard library)

Audits a dump of stored password hashes (`user:hash` lines from an htpasswd file, a `/etc/shadow` export or a database query) **without cracking anything**. Each hash is identified by its format, its cost parameters are checked against the OWASP Password Storage Cheat Sheet minimums, and accounts that share one identical hash are flagged. Every account gets a rating (STRONG / LEGACY / WEAK / BROKEN) and the whole file gets a 0-100 risk score with CI exit codes.

## Why it matters

When a database leaks, the hashing scheme decides whether attackers recover a handful of passwords or nearly all of them. Real systems carry years of history: a few accounts still on unsalted MD5 from the first version, PBKDF2 with the iteration count from 2015, bcrypt with a cost someone lowered for a load test. None of this is visible from the login page. Reading the stored hash strings is enough to find it, so you can force a rehash on next login before the breach rather than after.

## How it works

1. **Parse.** Each non-comment line is `user:hash[:more shadow fields]`. Locked entries (`*`, `!`, `!!`, `x`) are skipped; a `!` in front of a real hash is stripped and the hash is still audited.
2. **Identify the scheme** from the string format: `$argon2id$`, `$2b$` (bcrypt), `$scrypt$`, `$pbkdf2-sha256$` / Django `pbkdf2_sha256$`, `$y$` (yescrypt), `$6$` / `$5$` (sha512/sha256-crypt), `$1$` (md5crypt), `$apr1$`, LDAP `{SSHA}` / `{SHA}`, bare hex (MD5/NTLM, SHA-1, SHA-256, SHA-512 by length) and 13-char DES crypt. Numeric parameters (memory, iterations, cost, rounds) are extracted.
3. **Check the policy.**

   | Rule | Severity | Fires when |
   |---|---|---|
   | `UNSALTED_FAST_HASH` | critical | raw MD5/NTLM/SHA hex or LDAP `{SHA}` / `{MD5}` |
   | `BROKEN_SCHEME` | critical | md5crypt, apr1, DES crypt, `{SSHA}` / `{SMD5}` |
   | `PLAINTEXT_SUSPECT` | critical | the value matches no known hash format |
   | `EMPTY_PASSWORD` | critical | the hash field is empty |
   | `WEAK_PARAMS` | high | argon2id below every OWASP (m, t) pair, e.g. m=19456 KiB & t=2; bcrypt cost < 10; scrypt N < 2^17 or r < 8; PBKDF2 below 600,000 (SHA-256), 210,000 (SHA-512) or 1,300,000 (SHA-1) iterations |
   | `SHARED_HASH` | high | two or more accounts have the identical hash string: same password and no unique salt |
   | `LEGACY_SCHEME` | medium | sha512crypt / sha256crypt (salted but not memory-hard), argon2i / argon2d |

4. **Rate and score.** An account's rating comes from its worst finding: none = STRONG, medium = LEGACY, high = WEAK, critical = BROKEN (weights 0 / 15 / 30 / 40). Risk = 100 × sum of account weights / (40 × accounts). Verdict: `FAIL` if any account is BROKEN, `WARN` if any other finding, else `PASS`.

Exit codes: `0` PASS, `1` WARN, `2` FAIL, `3` file not found.

## How to run

```bash
cd projects/019-password-hash-auditor
python hash_auditor.py examples/users.txt
python hash_auditor.py examples/users.txt --json
python -m pytest -q
```

`examples/users.txt` is a synthetic dump with one account per typical case (no real users or passwords).

## Example output

`python hash_auditor.py examples/users.txt`:

```text
Audited 8 accounts from users.txt (1 locked skipped)
STRONG  alice    argon2id(m=19456,t=2,p=1)
STRONG  bob      bcrypt(cost=12)
WEAK    carol    bcrypt(cost=8)
        - WEAK_PARAMS: bcrypt cost 8 < 10 (4x too fast)
WEAK    dave     pbkdf2-sha256(iterations=100000)
        - WEAK_PARAMS: pbkdf2-sha256 100,000 iterations < 600,000
LEGACY  erin     sha512crypt(rounds=5000)
        - LEGACY_SCHEME: sha512crypt rounds=5,000: salted but not memory-hard
BROKEN  frank    md5crypt
        - BROKEN_SCHEME: md5crypt is fast enough to brute-force on a GPU
BROKEN  grace    raw MD5 or NTLM
        - UNSALTED_FAST_HASH: raw MD5 or NTLM: no salt, no work factor, rainbow-table friendly
        - SHARED_HASH: grace, heidi share one hash: same password, no unique salt
BROKEN  heidi    raw MD5 or NTLM
        - UNSALTED_FAST_HASH: raw MD5 or NTLM: no salt, no work factor, rainbow-table friendly
        - SHARED_HASH: grace, heidi share one hash: same password, no unique salt
Risk: 61/100  verdict: FAIL  (2 strong, 1 legacy, 2 weak, 3 broken)
```

## Limitations & ideas

- Identification is by format only. A 32-character hex string could be MD5, NTLM or something custom; either way it is unsalted and fast, so the verdict holds.
- Custom or peppered schemes (e.g. `sha256(pepper + password)` stored as bare hex) look like raw hashes; the auditor cannot see the pepper.
- `SHARED_HASH` only catches exact duplicates. Salted hashes of the same password differ, which is the point of salting.
- The thresholds are OWASP's current minimums and will rise over time; they live in constants at the top of the file.
- Ideas: a `--policy` file for custom minimums, a "rehash on next login" migration list per scheme, SARIF output, and reading directly from a database URL.
