"""Orders."""
from __future__ import annotations

from dataclasses import dataclass, field

from . import notify
from .models import Product


@dataclass
class Order:
    items: list[Product] = field(default_factory=list)

    def place(self) -> None:
        notify.order_placed(self)
