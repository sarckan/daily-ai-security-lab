"""Webhook Signature Verifier.

Verifies incoming webhook requests the careful way and shows what a naive
check would have let through. Two header styles are supported, both signed
with HMAC-SHA256 over ``"<timestamp>.<raw body>"``:

* ``Webhook-Signature: t=<unix ts>,v1=<hex>[,v1=<hex>...]`` (timestamp inside);
* ``X-Signature-256: sha256=<hex>`` plus ``Webhook-Timestamp: <unix ts>``.

Checks run in a fixed order and stop at the first failure: header present,
header well-formed, timestamp inside the window (stale / future), HMAC for
every active secret compared in constant time, and finally a bounded replay
cache of signatures already accepted. Every request gets a reason code.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import re
import sys
import time
from collections import OrderedDict
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from pathlib import Path

SIG_HEADER = "webhook-signature"       # t=...,v1=...
GH_HEADER = "x-signature-256"          # sha256=<hex>
TS_HEADER = "webhook-timestamp"        # unix seconds, used with sha256=
HEX64 = re.compile(r"[0-9a-f]{64}")
REASONS = ("VALID", "MISSING_HEADER", "MALFORMED_HEADER", "MISSING_TIMESTAMP",
           "STALE_TIMESTAMP", "FUTURE_TIMESTAMP", "BAD_SIGNATURE", "REPLAY")


@dataclass(frozen=True)
class Verdict:
    """Outcome for one request: ``reason`` is one of ``REASONS``."""
    request_id: str
    scheme: str
    reason: str
    detail: str
    secret_index: int | None = None
    naive_accepts: bool = False

    @property
    def valid(self) -> bool:
        return self.reason == "VALID"


class HeaderError(ValueError):
    """Raised by ``parse_signature`` with the reason code in ``args[0]``."""


def mac(secret: str, timestamp: int, body: bytes) -> str:
    """Hex HMAC-SHA256 of ``"<timestamp>.<body>"``."""
    return hmac.new(secret.encode(), f"{timestamp}.".encode() + body, hashlib.sha256).hexdigest()


def sign_v1(secret: str, body: bytes, timestamp: int) -> dict[str, str]:
    """Headers for the ``t=...,v1=...`` style."""
    return {"Webhook-Signature": f"t={timestamp},v1={mac(secret, timestamp, body)}"}


def sign_sha256(secret: str, body: bytes, timestamp: int) -> dict[str, str]:
    """Headers for the ``sha256=<hex>`` + timestamp-header style."""
    return {"X-Signature-256": f"sha256={mac(secret, timestamp, body)}",
            "Webhook-Timestamp": str(timestamp)}


def parse_signature(headers: Mapping[str, str]) -> tuple[str, int, list[str]]:
    """Return (scheme, timestamp, candidate signatures) or raise HeaderError(code, detail)."""
    h = {k.lower(): v.strip() for k, v in headers.items()}
    if SIG_HEADER in h:
        ts: int | None = None
        sigs: list[str] = []
        for part in h[SIG_HEADER].split(","):
            key, sep, value = part.strip().partition("=")
            if not sep:
                raise HeaderError("MALFORMED_HEADER", f"'{part.strip()[:20]}' is not key=value")
            if key == "t":
                if ts is not None or not value.isdigit():
                    raise HeaderError("MALFORMED_HEADER", "t must be one unix timestamp")
                ts = int(value)
            elif key == "v1":
                if not HEX64.fullmatch(value.lower()):
                    raise HeaderError("MALFORMED_HEADER", "v1 must be 64 hex chars")
                sigs.append(value.lower())
            # unknown keys (future schemes such as v2) are ignored
        if ts is None or not sigs:
            raise HeaderError("MALFORMED_HEADER", "need both t= and v1=")
        return "t/v1", ts, sigs
    if GH_HEADER in h:
        algo, _, sig = h[GH_HEADER].partition("=")
        if algo != "sha256" or not HEX64.fullmatch(sig.lower()):
            raise HeaderError("MALFORMED_HEADER", "expected sha256=<64 hex chars>")
        raw = h.get(TS_HEADER, "")
        if not raw:
            raise HeaderError("MISSING_TIMESTAMP", "sha256= needs a Webhook-Timestamp header")
        if not raw.isdigit():
            raise HeaderError("MALFORMED_HEADER", "Webhook-Timestamp is not an integer")
        return "sha256", int(raw), [sig.lower()]
    raise HeaderError("MISSING_HEADER", "no Webhook-Signature or X-Signature-256 header")


def naive_accepts(headers: Mapping[str, str], body: bytes, secrets: list[str]) -> bool:
    """What a typical first attempt does: ``==`` compare, no window, no replay cache.

    Kept only to show the difference; never use this to accept requests.
    """
    try:
        _, ts, sigs = parse_signature(headers)
    except HeaderError:
        return False
    return any(mac(s, ts, body) == sig for s in secrets for sig in sigs)


class Verifier:
    """Stateful verifier holding the active secrets and the replay cache."""

    def __init__(self, secrets: list[str], tolerance: int = 300, future_skew: int = 60,
                 cache_size: int = 10_000) -> None:
        if not secrets or not all(secrets):
            raise ValueError("at least one non-empty secret is required")
        self.secrets = list(secrets)
        self.tolerance = tolerance
        self.future_skew = future_skew
        self.cache_size = cache_size
        self._seen: OrderedDict[str, tuple[float, str]] = OrderedDict()  # sig -> (time, id)

    def _remember(self, sig: str, now: float, request_id: str) -> None:
        horizon = now - self.tolerance - self.future_skew  # older entries fail the window anyway
        while self._seen and next(iter(self._seen.values()))[0] < horizon:
            self._seen.popitem(last=False)
        self._seen[sig] = (now, request_id)
        while len(self._seen) > self.cache_size:
            self._seen.popitem(last=False)

    def verify(self, headers: Mapping[str, str], body: bytes, now: float,
               request_id: str = "-") -> Verdict:
        """Run every check in order; an accepted signature is cached to block replays."""
        naive = naive_accepts(headers, body, self.secrets)

        def out(scheme: str, reason: str, detail: str, idx: int | None = None) -> Verdict:
            return Verdict(request_id, scheme, reason, detail, idx, naive)

        try:
            scheme, ts, candidates = parse_signature(headers)
        except HeaderError as err:
            code, detail = err.args
            return out({"MISSING_HEADER": "-", "MISSING_TIMESTAMP": "sha256"}.get(code, "?"),
                       code, detail)
        age = int(now) - ts
        if age > self.tolerance:
            return out(scheme, "STALE_TIMESTAMP", f"age {age} s > {self.tolerance} s")
        if -age > self.future_skew:
            return out(scheme, "FUTURE_TIMESTAMP", f"{-age} s ahead > {self.future_skew} s")
        match: tuple[int, str] | None = None
        for index, secret in enumerate(self.secrets, 1):
            expected = mac(secret, ts, body)
            for cand in candidates:  # no early exit: timing does not reveal which part failed
                if hmac.compare_digest(expected, cand) and match is None:
                    match = (index, cand)
        if match is None:
            return out(scheme, "BAD_SIGNATURE", f"none of {len(self.secrets)} secrets matches")
        index, sig = match
        if sig in self._seen:
            return out(scheme, "REPLAY", f"signature already accepted ({self._seen[sig][1]})", index)
        self._remember(sig, now, request_id)
        note = " (rotation)" if index > 1 else ""
        return out(scheme, "VALID", f"secret #{index}{note}, age {age} s", index)


def verify_file(path: Path, now: float, secrets: list[str] | None = None,
                tolerance: int | None = None) -> tuple[Verifier, list[Verdict]]:
    """Verify every request in a JSON file, in order, sharing one replay cache."""
    data = json.loads(path.read_text(encoding="utf-8"))
    v = Verifier(secrets or data.get("secrets", []),
                 tolerance if tolerance is not None else data.get("tolerance", 300))
    verdicts = [v.verify(r.get("headers", {}), r.get("body", "").encode(), now,
                         r.get("id", f"#{i}")) for i, r in enumerate(data["requests"], 1)]
    return v, verdicts


def render(source: str, v: Verifier, verdicts: list[Verdict], now: float) -> str:
    out = [f"Verified {len(verdicts)} requests from {source}  "
           f"({len(v.secrets)} secrets, window {v.tolerance} s, now {int(now)})",
           f"{'ID':<8} {'SCHEME':<7} {'VERDICT':<18} {'NAIVE':<7} DETAIL"]
    for r in verdicts:
        out.append(f"{r.request_id:<8} {r.scheme:<7} {r.reason:<18} "
                   f"{'accept' if r.naive_accepts else 'reject':<7} {r.detail}")
    ok = sum(r.valid for r in verdicts)
    unsafe = sum(r.naive_accepts and not r.valid for r in verdicts)
    out.append(f"Result: {ok} valid, {len(verdicts) - ok} rejected · naive == check "
               f"would accept {ok + unsafe} ({unsafe} unsafe)")
    return "\n".join(out)


def to_json(source: str, verdicts: list[Verdict]) -> str:
    ok = sum(r.valid for r in verdicts)
    return json.dumps({
        "source": source, "valid": ok, "rejected": len(verdicts) - ok,
        "naive_unsafe_accepts": sum(r.naive_accepts and not r.valid for r in verdicts),
        "results": [{**asdict(r), "valid": r.valid} for r in verdicts],
    }, indent=2)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Verify HMAC-SHA256 signed webhook requests.")
    ap.add_argument("file", type=Path, help="JSON file of recorded requests")
    ap.add_argument("--now", type=float, help="unix time to verify against (default: clock)")
    ap.add_argument("--secret", action="append", help="active secret (repeat for rotation; "
                    "overrides the file's 'secrets')")
    ap.add_argument("--tolerance", type=int, help="max age in seconds (default 300)")
    ap.add_argument("--json", action="store_true", help="print a JSON report")
    args = ap.parse_args(argv)
    if not args.file.is_file():
        print(f"error: {args.file} not found", file=sys.stderr)
        return 2
    now = args.now if args.now is not None else time.time()
    try:
        v, verdicts = verify_file(args.file, now, args.secret, args.tolerance)
    except (ValueError, KeyError) as err:
        print(f"error: {args.file}: {err}", file=sys.stderr)
        return 2
    name = args.file.name
    print(to_json(name, verdicts) if args.json else render(name, v, verdicts, now))
    return 0 if all(r.valid for r in verdicts) else 1


if __name__ == "__main__":
    sys.exit(main())
