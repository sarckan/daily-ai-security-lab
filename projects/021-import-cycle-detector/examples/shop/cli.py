"""Command line entry point."""
import shop.config
from . import orders
from .models import Product


def main() -> None:
    order = orders.Order([Product("PEN-01", 2.5)])
    order.place()
    print(shop.config.CURRENCY)
