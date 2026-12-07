"""Discount rules."""
from .models import Product

BULK_SKUS = {"PEN-01"}


def apply_discount(product: Product, amount: float) -> float:
    return amount * 0.9 if product.sku in BULK_SKUS else amount
