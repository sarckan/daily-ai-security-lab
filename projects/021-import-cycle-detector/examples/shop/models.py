"""Domain objects."""
from dataclasses import dataclass

from .pricing import price_for


@dataclass
class Product:
    sku: str
    base_price: float

    def price(self, qty: int = 1) -> float:
        return price_for(self, qty)
