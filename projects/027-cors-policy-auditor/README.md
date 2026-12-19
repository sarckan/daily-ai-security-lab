# 027 · CORS Policy Auditor

▶ **Watch the 30-second demo:** [demo.mp4](demo.mp4)

**Category:** Security · **Language:** Python 3.11+ · **Dependencies:** none (standard library)

Audits a Cross-Origin Resource Sharing (CORS) policy offline. You describe the policy in a small JSON file; the auditor runs static rules on it and then replays attacker-style `Origin` headers, built from your own trusted domains, through the same matching logic your server uses. Every bypass is reported with the exact origin that gets through.

## Why it matters

CORS decides which other websites may read your API's responses from a user's browser. With `Access-Control-Allow-Credentials: true`, a mistake means any site the user visits can read their data with their cookies. The mistakes are small: an origin regex like `https://.*shop.example` checked with `re.match` also accepts `https://shop.example.attacker.test` and `https://attackershop.example`, and the unescaped dot accepts `https://shopxexample`. Unit tests rarely send those origins, so the bug ships.

## How it works

1. **Load the policy** (`allow_origins`, `allow_origin_regex` + `regex_mode`, `reflect_origin`, `allow_credentials`, methods, headers, exposed headers, `max_age`, and the `trusted` domains you mean to allow). `regex_mode` is how your server applies the regex: `match` (default, like Flask-CORS), `fullmatch` or `search`.
2. **Build probes** from each trusted domain `d`: `https://d` and `https://app.d` (should pass), and `null`, `https://attacker.test`, `https://d.attacker.test` (suffix append), `https://attackerd` (prefix join), `http://d` (plain http) and `d` with its first dot replaced by `x` (unescaped dot). Hosts in `allow_origins` get the same treatment.
3. **Replay.** Each probe is checked with the policy's own matcher. An origin is *trusted* only if it is `https` and its host is `d` or ends in `.d`. An untrusted origin that is allowed is a bypass.
4. **Static rules.**

   | Rule | Severity | What it catches |
   |---|---|---|
   | CORS001 | HIGH | `*` origin together with credentials |
   | CORS002 | HIGH / CRITICAL* | Origin header reflected back |
   | CORS003 | HIGH / CRITICAL* | `null` origin allowed |
   | CORS004 | HIGH / CRITICAL* | a probe origin bypasses the policy |
   | CORS005 | MEDIUM | plain-http origin allowed |
   | CORS006 | MEDIUM | unescaped `.` in the origin regex |
   | CORS007 | MEDIUM | regex not anchored (`$` for match/search, `^` for search) |
   | CORS008 | LOW | all methods allowed with credentials |
   | CORS009 | LOW | all request headers allowed with credentials |
   | CORS010 | MEDIUM | `Authorization`, `Set-Cookie`, `X-API-Key` or `X-CSRF-Token` exposed |
   | CORS011 | LOW | preflight `max_age` over one day |
   | CORS012 | LOW | `*` origin without credentials (public data only) |

   \* CRITICAL when `allow_credentials` is true.

5. **Score.** CRITICAL 40, HIGH 25, MEDIUM 10, LOW 3, capped at 100. Grade A (0), B (≤10), C (≤25), D (≤50), F. Exit code 2 for any HIGH/CRITICAL, 1 for MEDIUM, 0 otherwise, 3 for an invalid policy file.

## How to run

```bash
cd projects/027-cors-policy-auditor
python cors_auditor.py examples/weak_policy.json
python cors_auditor.py examples/strong_policy.json --json
python -m pytest -q
```

## Example output

`python cors_auditor.py examples/weak_policy.json`:

```text
CORS audit: weak_policy.json

Origin probes:
  ALLOWED  null                                (null origin)  <-- bypass
  blocked  https://attacker.test               (foreign site)
  ALLOWED  https://shop.example                (trusted)
  ALLOWED  https://app.shop.example            (trusted subdomain)
  ALLOWED  https://shop.example.attacker.test  (suffix append)  <-- bypass
  blocked  http://shop.example                 (plain http)
  ALLOWED  https://attackershop.example        (prefix join)  <-- bypass
  ALLOWED  https://shopxexample                (unescaped dot)  <-- bypass

Findings:
  CRITICAL CORS003  'null' origin allowed: sandboxed iframes and file:// pages send it
  CRITICAL CORS004  bypass: suffix append origin is allowed  [https://shop.example.attacker.test]
  CRITICAL CORS004  bypass: prefix join origin is allowed  [https://attackershop.example]
  CRITICAL CORS004  bypass: unescaped dot origin is allowed  [https://shopxexample]
  MEDIUM   CORS006  unescaped '.' in origin regex matches any character  [https://.*shop.example]
  MEDIUM   CORS007  origin regex not anchored with '$' under re.match  [https://.*shop.example]
  MEDIUM   CORS010  sensitive response header exposed to scripts  [Authorization]
  LOW      CORS008  all methods allowed with credentials; list only the ones you need
  LOW      CORS011  preflight cached for 604800s (> 1 day): policy fixes take long to apply

Risk score: 100/100  Grade: F
```

The fixed version, `examples/strong_policy.json`, uses `^https://[a-z0-9-]+\.shop\.example$` with `fullmatch`, drops `null`, lists methods and headers explicitly and scores `0/100  Grade: A`.

## Limitations & ideas

- It audits the policy you describe, not a live server: if your framework matches origins differently from the three `regex_mode`s, results can differ.
- Probes are a fixed, targeted set, not an exhaustive proof. A regex can still accept origins that none of the probes try.
- Origins are compared case-sensitively and without port normalisation, as most frameworks do.
- Ideas: importers for Flask-CORS, Starlette, Express `cors` and nginx configs; proving regex safety with an automaton instead of probes; SARIF output for CI.
