"""Regenerate examples/requests.json with genuinely computed signatures.

All secrets are plain demo words. Timestamps are fixed relative to NOW so the
CLI output is deterministic when run with ``--now 1796900000``.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from webhook_verifier import sign_sha256, sign_v1  # noqa: E402

NOW = 1_796_900_000
CURRENT, PREVIOUS, GUESS = "demo-secret-2026", "demo-secret-2025", "attacker-guess"


def body(event: str, amount: int) -> str:
    return json.dumps({"event": event, "order": "A-1042", "amount": amount, "currency": "EUR"},
                      separators=(",", ":"))


paid = body("payment.succeeded", 4200)
refund = body("refund.created", 1500)
ship = body("order.shipped", 0)
first = sign_v1(CURRENT, paid.encode(), NOW - 42)

requests = [
    ("evt-001", "fresh delivery, current secret", first, paid),
    ("evt-002", "sha256= header + timestamp header", sign_sha256(CURRENT, ship.encode(), NOW - 10), ship),
    ("evt-003", "sender still on the previous secret", sign_v1(PREVIOUS, refund.encode(), NOW - 5), refund),
    ("evt-004", "evt-001 captured and sent again", first, paid),
    ("evt-005", "amount edited after signing", first, paid.replace("4200", "9900")),
    ("evt-006", "old capture replayed 15 min later", sign_v1(CURRENT, refund.encode(), NOW - 900), refund),
    ("evt-007", "timestamp pushed into the future", sign_v1(CURRENT, paid.encode(), NOW + 600), paid),
    ("evt-008", "forged with a guessed secret", sign_v1(GUESS, refund.encode(), NOW - 3), refund),
    ("evt-009", "sha256= without a timestamp", {"X-Signature-256": sign_sha256(CURRENT, ship.encode(), NOW)["X-Signature-256"]}, ship),
    ("evt-010", "broken header", {"Webhook-Signature": "t=yesterday,v1=abc"}, paid),
    ("evt-011", "no signature at all", {"Content-Type": "application/json"}, paid),
]

doc = {
    "secrets": [CURRENT, PREVIOUS],
    "tolerance": 300,
    "requests": [{"id": i, "note": n, "headers": h, "body": b} for i, n, h, b in requests],
}
out = Path(__file__).with_name("requests.json")
out.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
print(f"wrote {len(requests)} requests to {out.name}")
