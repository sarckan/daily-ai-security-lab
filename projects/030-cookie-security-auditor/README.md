# 030 · Set-Cookie Security Auditor

▶ **Watch the 30-second demo:** [demo.mp4](demo.mp4)

**Category:** Security · **Language:** Python 3.11+ · **Dependencies:** none (standard library)

Audits the `Set-Cookie` headers your application sends, offline. Paste a raw HTTP response (from `curl -sI` against your own app, browser dev tools or a test fixture) and it parses every cookie the way a browser does, then checks it against 12 rules:

| Rule | Severity | What it catches |
|---|---|---|
| `C01` | HIGH (session) / MEDIUM | no `Secure` flag: the cookie travels over plain HTTP |
| `C02` | HIGH | session cookie without `HttpOnly`: any XSS can read it (CSRF cookies are exempt) |
| `C03` | MEDIUM (session) / LOW | no `SameSite`: cross-site behaviour left to browser defaults |
| `C04` | HIGH | `SameSite=None` without `Secure`: browsers reject the cookie |
| `C05` | HIGH | `__Secure-` prefix without `Secure` |
| `C06` | HIGH | `__Host-` prefix broken: needs `Secure`, `Path=/` and no `Domain` |
| `C07` | MEDIUM | session cookie with `Domain=`: shared with every subdomain |
| `C08` | MEDIUM | session cookie living more than 30 days (`Max-Age` or `Expires`) |
| `C09` | HIGH | session ID under 64 bits of estimated entropy: guessable |
| `C10` | MEDIUM | authorisation flag (`role=admin`, `is_admin=true`) or an e-mail address in the value |
| `C11` | LOW | same cookie set twice with different attributes |
| `C12` | LOW | `Domain` that does not match the host (`--host`): browsers ignore the cookie |

A cookie counts as a **session cookie** when its name contains `sess`, `sid`, `auth`, `token`, `jwt`, `login`, `remember`, `csrf` or `xsrf`.

## Why it matters

Cookie flags are one-line fixes, yet missing `HttpOnly`, `Secure` or `SameSite` on a session cookie turns an XSS, a downgraded connection or a cross-site request into account takeover. They are also easy to lose in a refactor or a framework upgrade. Running this on a captured response in CI catches the regression before it ships.

## How it works

1. **Parse.** Every `Set-Cookie:` line becomes a name, a value and a case-insensitive attribute map; all other header lines are ignored.
2. **Classify.** Session-like cookie names get stricter severities.
3. **Check.** Rules `C01`-`C10` and `C12` run per cookie; `C11` compares cookies with the same name. Entropy is estimated as `length × log2(alphabet)`, where the alphabet is the smallest of digits (10), hex (16), lowercase alphanumerics (36), alphanumerics (62) or base64 (64) that covers the value.
4. **Score.** HIGH = 25, MEDIUM = 10, LOW = 3 points, capped at 100. Grade A (0), B (≤15), C (≤35), D (≤60), F (>60).
5. **Exit code.** 1 if any finding is at least `--fail-on` (default HIGH), 2 for unreadable input or no cookies, otherwise 0.

## How to run

```bash
cd projects/030-cookie-security-auditor
python cookie_auditor.py examples/response_headers.txt --host app.example.com
python cookie_auditor.py examples/fixed_headers.txt --host app.example.com --json
curl -sI https://your-own-app.example | python cookie_auditor.py - --fail-on MEDIUM
python -m pytest -q
```

## Example output

`python cookie_auditor.py examples/response_headers.txt --host app.example.com`:

```text
Cookies: 5   findings: 11

sessionid (line 3, session): 6 issue(s)
  HIGH   C01  no Secure flag: sent over plain HTTP
  HIGH   C02  session cookie without HttpOnly: readable by any XSS
  MEDIUM C03  no SameSite: cross-site behaviour left to browser defaults
  MEDIUM C07  Domain=.example.com shares the session with every subdomain
  MEDIUM C08  session lives 90 days (> 30)
  HIGH   C09  session ID has ~17 bits of entropy (< 64): guessable
__Host-csrf (line 4, session): 1 issue(s)
  HIGH   C06  __Host- prefix broken: Path must be /
prefs (line 5, other): 3 issue(s)
  MEDIUM C01  no Secure flag: sent over plain HTTP
  LOW    C03  no SameSite: cross-site behaviour left to browser defaults
  MEDIUM C10  authorisation decision stored client-side in the cookie value
tracking (line 6, other): 1 issue(s)
  LOW    C12  Domain=ads.other.net does not match host app.example.com: browsers ignore it
__Host-auth (line 7, session): OK

Risk score: 100/100   grade: F
```

`examples/fixed_headers.txt` holds the same cookies configured properly (`__Host-` prefix, `Secure; HttpOnly; SameSite`, 8-hour session, no role in the value) and scores `0/100, grade A`, exit code 0.

## Limitations & ideas

- Session detection is by cookie name. A session cookie called `x` is treated as an ordinary cookie; rename it or extend `SESSION_NAME`.
- The entropy figure is an upper bound from the character set, not a randomness test: a long, predictable value (a timestamp in hex) still passes `C09`.
- It audits the headers it is given; it does not crawl or send requests. Use it on responses from systems you own.
- Ideas: HAR file input, decoding JWT cookies to check `exp` and `alg`, a `--fix` mode that prints the corrected header, and per-cookie allow-lists for known third-party cookies.
