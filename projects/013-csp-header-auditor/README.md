# 013 · CSP Header Auditor

▶ **Watch the 30-second demo:** [demo.mp4](demo.mp4)

**Category:** Security · **Language:** Python 3.11+ (standard library only)

Parses a `Content-Security-Policy` header offline and tells you how much cross-site scripting (XSS) protection it actually gives. Each finding names the directive to fix, with a 0–100 risk score, an A–F grade and CI-friendly exit codes.

## Why it matters

A CSP is the last line of defence when an XSS bug slips through: even if an attacker injects `<script>`, the browser refuses to run it. But many real-world policies are written once, loosened under deadline pressure and never checked again. A single `'unsafe-inline'`, a `https:` wildcard or an allowlisted public CDN quietly turns the policy into decoration while the header still *looks* present in every security scan.

This tool reads the policy the way a browser does (including the `default-src` fallback and the rules for nonces and `'strict-dynamic'`) and explains each weakness in one line.

## How it works

1. **Parse** the header into `{directive: [sources]}`: optional `Content-Security-Policy:` prefix stripped, names lower-cased, the first copy of a duplicated directive wins (as in browsers).
2. **Resolve** the effective script policy: `script-src`, or `default-src` when it is missing. A nonce or hash makes browsers ignore `'unsafe-inline'`; `'strict-dynamic'` plus a nonce/hash makes them ignore host allowlists, so those rules are skipped.
3. **Run 11 rules:**

   | Rule | Severity | What it catches |
   |---|---|---|
   | `CSP001` | critical | No `script-src` and no `default-src`: scripts load from anywhere |
   | `CSP002` | critical | `'unsafe-inline'` in the script policy without a nonce or hash |
   | `CSP003` | high | `'unsafe-eval'` allows `eval()` / `new Function()` |
   | `CSP004` | high | Wildcard or scheme-only script source: `*`, `https:`, `http:`, `data:`, `blob:` |
   | `CSP005` | medium | Allowlisted public CDN / API host that serves bypass gadgets (old libraries, JSONP) |
   | `CSP006` | high | `object-src` is not `'none'` (directly or via `default-src`) |
   | `CSP007` | medium | Missing `base-uri` (injected `<base>` hijacks relative script URLs) |
   | `CSP008` | medium | Missing `frame-ancestors` (clickjacking) |
   | `CSP009` | medium | Plain `http://` source in any directive |
   | `CSP010` | low | Unknown directive, usually a typo such as `frame-ancestor` |
   | `CSP011` | low | No `report-uri` / `report-to`, so violations go unnoticed |

4. **Score:** critical 40, high 25, medium 10, low 5, summed and capped at 100. Grade: A = 0, B ≤ 15, C ≤ 35, D ≤ 60, F above.

Exit codes: `0` nothing at or above `--fail-on` (default `high`), `1` at least one such finding, `2` unreadable file or empty policy.

## How to run

```bash
cd projects/013-csp-header-auditor
python csp_auditor.py examples/weak_policy.txt
python csp_auditor.py --policy "default-src 'self'; script-src 'self'"
curl -sI https://your-site.example | grep -i content-security-policy | python csp_auditor.py -
python -m pytest -q
```

Options: `--policy STRING` audit a string instead of a file, `--json`, `--fail-on {low,medium,high,critical}`. Use `-` as the file to read from stdin, which makes it easy to check your own site's header in CI.

## Example output

```
examples/weak_policy.txt  4 directives  risk 100/100  grade F  (9 findings)
  CRITICAL CSP002  script-src: 'unsafe-inline' lets any injected <script> run (use nonces or hashes)
  HIGH     CSP003  script-src: 'unsafe-eval' allows eval()/new Function() on attacker strings
  HIGH     CSP006  object-src: object-src is not 'none': <object>/<embed> plugins can run code
  MEDIUM   CSP005  script-src: allowlisted CDN https://cdnjs.cloudflare.com hosts bypass gadgets (prefer nonces + 'strict-dynamic')
  MEDIUM   CSP007  base-uri: missing base-uri: an injected <base> tag can hijack relative script URLs
  MEDIUM   CSP008  frame-ancestors: missing frame-ancestors: any site can frame this page (clickjacking)
  MEDIUM   CSP009  script-src: plain-http source http://analytics.example.com can be swapped on the network
  LOW      CSP010  frame-ancestor: unknown directive 'frame-ancestor' is ignored by browsers (typo?)
  LOW      CSP011  report-to: no report-uri/report-to: violations and attacks go unnoticed
```

`examples/strict_policy.txt` (nonce + `'strict-dynamic'`, `object-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'`, reporting) scores `0/100`, grade A. Note that it still contains `'unsafe-inline' https:` as a fallback for old browsers; modern browsers ignore both because of the nonce and `'strict-dynamic'`, so the tool correctly does not flag them.

## Limitations & ideas

- Audits script, plugin, base and framing protection; it does not judge `style-src`, `img-src` or `connect-src` beyond plain-http and typo checks.
- One policy at a time. When a response sends several CSP headers, browsers enforce all of them; combining them is not modelled.
- The gadget-host list is a short, curated sample, not a complete database.
- Ideas: `Content-Security-Policy-Report-Only` awareness, combining multiple policies, `<meta>` tag extraction from HTML, suggested fixed policy output, Trusted Types checks.
