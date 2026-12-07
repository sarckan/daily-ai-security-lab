"""Customer notifications."""
from __future__ import annotations

from typing import TYPE_CHECKING

from . import config

if TYPE_CHECKING:
    from .models import Product


def order_placed(order) -> str:
    from .orders import Order  # deferred: runs only when called

    assert isinstance(order, Order)
    return f"order of {len(order.items)} items placed ({config.CURRENCY})"


def back_in_stock(product: Product) -> str:
    return f"{product.sku} is back"
