# 019 · Webhook Signature Verifier

▶ **Watch the 30-second demo:** [demo.mp4](demo.mp4)

**Category:** Security · **Language:** Python 3.11+ · **Dependencies:** none (standard library)

A small library and CLI that verifies incoming webhook requests the careful way: HMAC-SHA256 over `timestamp.body`, a timestamp window, constant-time comparison against every active secret (so you can rotate keys without downtime) and a bounded replay cache. Each request gets a verdict with a reason code (`VALID`, `BAD_SIGNATURE`, `REPLAY`, `STALE_TIMESTAMP`, ...). Next to every verdict it also shows what a naive check (`==` compare, no timestamp window, no replay cache) would have done, so you can see exactly which requests slip through a first-attempt implementation.

## Why it matters

A webhook endpoint is a public URL that moves money, ships orders or triggers deployments. The signature is the only thing that tells you the request came from the provider. Most broken implementations do compute the HMAC correctly; they fail around it. A plain `==` compare can leak through timing how many leading characters were right. Without a timestamp window, a request captured from a log, a proxy or a misconfigured debug endpoint stays valid forever. Without a replay cache, the same "payment succeeded" event can be delivered twice within the window. Rotating a secret without a grace period drops real deliveries, so people postpone rotation.

## How it works

1. **Find the header.** Two styles are accepted (header names are case-insensitive):
   - `Webhook-Signature: t=<unix ts>,v1=<hex>[,v1=<hex>...]`: the timestamp lives inside the header; several `v1` values are allowed, unknown keys such as `v0=` are ignored;
   - `X-Signature-256: sha256=<hex>` plus `Webhook-Timestamp: <unix ts>`.
2. **Parse strictly.** The timestamp must be one integer and every signature exactly 64 hex characters.
3. **Timestamp window.** Reject if older than the tolerance (default 300 s) or more than 60 s in the future, measured against `--now` or the system clock. The timestamp is part of the signed message, so an attacker cannot move an old capture forward without breaking the MAC.
4. **HMAC for each active secret.** `HMAC-SHA256(secret, "<ts>." + raw body)` is computed for every secret, and each is compared with every candidate using `hmac.compare_digest` (constant time, no early exit). The matching secret's index is reported, so you can see who still signs with the old key.
5. **Replay cache.** Only a request that passed every check is remembered (by its signature), so forged junk cannot fill the cache. A second delivery of an accepted signature is `REPLAY`. The cache is an ordered dict bounded by size (default 10,000) whose entries expire after tolerance + skew, because anything older already fails step 3.

| Reason | Fires when | Naive check |
|---|---|---|
| `VALID` | all checks pass | accepts |
| `MISSING_HEADER` | neither signature header is present | rejects |
| `MALFORMED_HEADER` | bad `t=`, not 64 hex chars, wrong algorithm, non-integer timestamp | rejects |
| `MISSING_TIMESTAMP` | `sha256=` header without `Webhook-Timestamp` | rejects |
| `STALE_TIMESTAMP` | signed more than `tolerance` seconds ago | **accepts** |
| `FUTURE_TIMESTAMP` | signed more than 60 s in the future | **accepts** |
| `BAD_SIGNATURE` | no active secret produces any of the signatures (tampered body, forged, moved timestamp) | rejects |
| `REPLAY` | the signature was already accepted earlier | **accepts** |

Exit codes: `0` every request is `VALID`, `1` at least one was rejected, `2` input file missing or invalid.

As a library:

```python
from webhook_verifier import Verifier
v = Verifier(["current-secret", "previous-secret"], tolerance=300)
verdict = v.verify(request.headers, request.body, now=time.time())
if not verdict.valid:
    abort(400, verdict.reason)
```

## How to run

```bash
cd projects/019-webhook-signature-verifier
python webhook_verifier.py examples/requests.json --now 1796900000
python webhook_verifier.py examples/requests.json --now 1796900000 --json
python -m pytest -q
```

`examples/requests.json` holds 11 synthetic recorded requests with genuinely computed signatures (demo secrets `demo-secret-2026` and `demo-secret-2025`). `examples/make_requests.py` regenerates it. Timestamps are fixed, so pass `--now` for deterministic output; `--secret` (repeatable) overrides the secrets in the file and `--tolerance` the window.

## Example output

`python webhook_verifier.py examples/requests.json --now 1796900000`:

```text
Verified 11 requests from requests.json  (2 secrets, window 300 s, now 1796900000)
ID       SCHEME  VERDICT            NAIVE   DETAIL
evt-001  t/v1    VALID              accept  secret #1, age 42 s
evt-002  sha256  VALID              accept  secret #1, age 10 s
evt-003  t/v1    VALID              accept  secret #2 (rotation), age 5 s
evt-004  t/v1    REPLAY             accept  signature already accepted (evt-001)
evt-005  t/v1    BAD_SIGNATURE      reject  none of 2 secrets matches
evt-006  t/v1    STALE_TIMESTAMP    accept  age 900 s > 300 s
evt-007  t/v1    FUTURE_TIMESTAMP   accept  600 s ahead > 60 s
evt-008  t/v1    BAD_SIGNATURE      reject  none of 2 secrets matches
evt-009  sha256  MISSING_TIMESTAMP  reject  sha256= needs a Webhook-Timestamp header
evt-010  ?       MALFORMED_HEADER   reject  t must be one unix timestamp
evt-011  -       MISSING_HEADER     reject  no Webhook-Signature or X-Signature-256 header
Result: 3 valid, 8 rejected · naive == check would accept 6 (3 unsafe)
```

## Limitations & ideas

- The replay cache lives in memory in one process. Behind several workers you need a shared store (Redis `SET NX` with a TTL equal to the window) or the provider's delivery ID with a unique constraint.
- If more than `cache_size` signatures arrive inside one window, the oldest are evicted and could be replayed; size the cache for your peak rate × window.
- Real providers differ in details: some sign the body only with no timestamp (then a delivery ID is the only replay defence), some use base64 instead of hex, some sign extra headers. The two header formats here are a common pattern, not any one provider's exact spec.
- The body must be the raw bytes as received. Verifying a re-serialised JSON object fails because whitespace and key order change.
- Ideas: base64 signatures, Ed25519 (asymmetric) webhooks, a delivery-ID replay key, a small WSGI/ASGI middleware, and a `--watch` mode that reads requests from a log.
