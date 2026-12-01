# 014 · Log PII Redactor

▶ **Watch the 30-second demo:** [demo.mp4](demo.mp4)

**Category:** Python Tooling · **Language:** Python 3.11+ (standard library only)

A small CLI that scrubs personal data and secrets out of log files before you paste them into a ticket, a chat or a vendor support case. E-mails, IPs, card numbers and IBANs become **stable keyed pseudonyms** (`<EMAIL:211e1d8b>`), so you can still follow one user through the log. Passwords, bearer tokens and JWTs are masked outright.

## Why it matters

Logs are the most-shared and least-reviewed data in most teams. A single debug line can carry a customer e-mail, a card number from a failed payment, or a `password=` from a login form, and once it lands in a ticket or a third-party tool it is out of your control (and inside GDPR / PCI DSS scope). Plain `sed` masking either misses things or destroys every number in the file. This tool validates each hit and keeps the log useful for debugging.

## How it works

1. **Detect** with 7 detectors, run in priority order. Earlier detectors win on overlapping text, so `token=<JWT>` is one hit, not two:

   | Kind | Action | Check that avoids false positives |
   |---|---|---|
   | `JWT` | masked | `eyJ….eyJ….sig` structure |
   | `BEARER` | masked | value after `Bearer`, 8+ chars |
   | `SECRET` | masked | value of `password` / `pwd` / `secret` / `token` / `api_key` / `access_key` `=` or `:` |
   | `EMAIL` | pseudonym | address with a dotted domain |
   | `IBAN` | pseudonym | ISO 13616 **mod-97** checksum |
   | `CARD` | pseudonym | 13-19 digits (spaces/dashes allowed) passing the **Luhn** checksum |
   | `IPV4` | pseudonym | every octet 0-255, no leading zeros |

2. **Pseudonymise** personal data with `HMAC-SHA256(key, kind:value)`, keeping the first 8 hex chars. Cards and IBANs are normalised first, so `4111 1111…` and `4111-1111…` get the same token. Without the key the tokens can't be reversed or brute-forced from a list of known e-mails.
3. **Report** lines read, lines changed, hits and unique values per kind (to stderr, or `--json`).

Exit codes: `0` success, `1` with `--check` when anything sensitive is found (use it as a CI gate on log fixtures), `2` unreadable file or unknown `--only` kind.

## How to run

```bash
cd projects/014-log-pii-redactor
python log_redactor.py examples/app.log --key demo
python log_redactor.py examples/app.log --key demo -o app.clean.log
python log_redactor.py examples/app.log --check --json
kubectl logs my-pod | python log_redactor.py - --only EMAIL,IPV4
python -m pytest -q
```

Options: `-o FILE` write the redacted log to a file, `--key` (or `LOG_REDACT_KEY`) for pseudonyms that stay the same across runs, `--only KINDS` to run a subset, `--check` report only and exit 1 on hits, `--json` machine-readable report. Use `-` to read stdin.

## Example output

`python log_redactor.py examples/app.log --key demo`

```
examples/app.log: 6 lines, 6 changed, 9 values redacted
  BEARER    1 hits    1 unique
  SECRET    1 hits    1 unique
  EMAIL     2 hits    1 unique
  IBAN      1 hits    1 unique
  CARD      1 hits    1 unique
  IPV4      3 hits    2 unique
2026-12-01T09:14:02Z INFO  login ok user=<EMAIL:211e1d8b> ip=<IPV4:46e17de1>
2026-12-01T09:14:09Z WARN  retry payment card=<CARD:e43221a7> order=78812
2026-12-01T09:15:31Z DEBUG POST /api/login password=[SECRET-REDACTED] ip=<IPV4:46e17de1>
2026-12-01T09:16:05Z INFO  refund to <IBAN:ee7b279c> for <EMAIL:211e1d8b>
2026-12-01T09:16:40Z DEBUG Authorization: Bearer [BEARER-REDACTED]
2026-12-01T09:17:12Z INFO  build 1.2.3 order=78812 latency_ms=184 ip=<IPV4:cb9bd56a>
```

Note what survived: `order=78812`, `build 1.2.3` and `latency_ms=184` are untouched, and the same IP `203.0.113.42` maps to `<IPV4:46e17de1>` on both lines where it appears.

## Limitations & ideas

- Regex + checksum detection: names, street addresses and free-text PII are not detected.
- About 1 in 10 random 13-19 digit numbers pass Luhn, so a long numeric ID can occasionally be redacted as a card (safe direction, but noisy).
- 8 hex chars of HMAC is plenty for correlation within a log, not a globally unique ID.
- No IPv6, phone numbers or national ID formats yet.
- Ideas: IPv6 and MAC detectors, keeping the /24 network of an IP, a JSON-lines mode that redacts by field name, a pre-commit hook for test fixtures.
