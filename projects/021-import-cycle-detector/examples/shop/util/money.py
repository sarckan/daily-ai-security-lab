"""Money helpers."""
from ..config import CURRENCY


def round_cents(amount: float) -> float:
    return round(amount, 2)


def fmt(amount: float) -> str:
    return f"{amount:.2f} {CURRENCY}"
