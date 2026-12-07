"""Price calculation."""
from shop.discounts import apply_discount
from .util.money import round_cents


def price_for(product, qty: int) -> float:
    return round_cents(apply_discount(product, product.base_price * qty))
