"""Generate the two example CSVs with a fixed seed.

Simulates per-record cross-entropy losses for a 3-class model:
``overfit_model.csv`` memorised its training set (members get very
confident, the rare class ``fraud`` most of all), ``regularized_model.csv``
generalises, so members and non-members look alike.
"""
from __future__ import annotations

import csv
import math
import random
from pathlib import Path

CLASSES = (("benign", 0.6), ("spam", 0.3), ("fraud", 0.1))


def _label(rng: random.Random) -> str:
    x, acc = rng.random(), 0.0
    for name, weight in CLASSES:
        acc += weight
        if x < acc:
            return name
    return CLASSES[-1][0]


def simulate(seed: int, overfit: bool, n: int = 1000) -> list[dict[str, str]]:
    rng = random.Random(seed)
    rows: list[dict[str, str]] = []
    for i in range(2 * n):
        member = i < n
        label = _label(rng)
        if overfit and member:
            a = 40.0 if label == "fraud" else 14.0
            p = rng.betavariate(a, 1.0)
        elif overfit:
            p = rng.betavariate(5.0, 1.6)
        else:
            p = rng.betavariate(6.2 if member else 5.8, 1.5)
        loss = -math.log(max(p, 1e-9))
        rows.append({"id": f"{'tr' if member else 'ho'}-{i % n:04d}", "label": label,
                     "loss": f"{loss:.5f}", "member": "1" if member else "0"})
    return rows


def write(path: Path, rows: list[dict[str, str]]) -> None:
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=["id", "label", "loss", "member"])
        writer.writeheader()
        writer.writerows(rows)


if __name__ == "__main__":
    here = Path(__file__).parent
    write(here / "overfit_model.csv", simulate(26, overfit=True))
    write(here / "regularized_model.csv", simulate(27, overfit=False))
    print("wrote overfit_model.csv and regularized_model.csv")
