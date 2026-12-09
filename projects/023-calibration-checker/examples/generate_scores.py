"""Regenerate examples/scores.csv: a synthetic, deliberately overconfident model.

Each alert gets a true risk q; its label is drawn from Bernoulli(q); the
model reports sigmoid(2.5 * logit(q)), i.e. it is 2.5x too sure of itself.
Seeded, so the file is identical on every run.
"""
import csv
import math
import random
from pathlib import Path

rng = random.Random(23)
out = Path(__file__).with_name("scores.csv")
with out.open("w", newline="") as fh:
    w = csv.writer(fh)
    w.writerow(["alert_id", "prob", "label"])
    for i in range(400):
        z = rng.gauss(-0.3, 1.1)               # true log-odds of "malicious"
        q = 1 / (1 + math.exp(-z))
        y = 1 if rng.random() < q else 0
        p = 1 / (1 + math.exp(-2.5 * z))       # overconfident score
        w.writerow([f"A{i:04d}", f"{p:.4f}", y])
print(f"wrote {out}")
