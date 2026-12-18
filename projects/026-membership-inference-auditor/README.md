# 026 · Membership Inference Risk Auditor

▶ **Watch the 30-second demo:** [demo.mp4](demo.mp4)

**Category:** AI/ML · **Language:** Python 3.11+ · **Dependencies:** none (standard library)

Measures how much a trained model leaks *who was in its training set*. You give it the model's loss on each record and whether that record was a training member; it runs the loss-threshold membership inference attack against your own model and tells you how well that attack works, which records it exposes and which class leaks the most.

## Why it matters

An overfit model is more confident on data it has seen. That difference is enough for an attacker with query access to tell whether a specific patient, customer or document was used for training, which is a privacy breach on its own (GDPR treats it as one) and the first step of training-data extraction. Accuracy on a holdout set does not show this risk. A membership audit does, and it takes one CSV that most training pipelines can already produce.

## How it works

1. **Load.** One row per record: `member` (1/0, yes/no) and either `loss` or `confidence` (the probability of the true class, turned into `-ln p`). Optional `label` and `id` columns.
2. **Attack.** The rule is *"member if loss <= t"*. Records are sorted by loss and every threshold `t` is swept (tied losses are taken together), giving the full ROC curve of the attack.
3. **Score.**
   - **AUC** of that curve with a 95% Hanley-McNeil interval. 0.5 = coin flip, 1.0 = every member identified.
   - **Best advantage** = max(TPR - FPR) and the threshold that reaches it.
   - **TPR at 1% and 0.1% FPR**: how many members an attacker identifies while almost never accusing a non-member. This is the number that matters in practice.
   - **Exposed members**: the record ids caught at 1% FPR, lowest loss first.
   - **AUC per class** (classes with at least 10 members and 10 non-members) to find where the model memorises most.
4. **Verdict.**

   | Verdict | Rule | Exit code |
   |---|---|---|
   | `HIGH` | AUC >= 0.75 or TPR@1%FPR >= 10% | 2 |
   | `MODERATE` | AUC >= 0.60 or TPR@1%FPR >= 3% | 1 |
   | `LOW` | otherwise | 0 |

   Exit code `3` means unreadable input (missing file or column, bad number, only one group).

## How to run

```bash
cd projects/026-membership-inference-auditor
python mia_auditor.py examples/overfit_model.csv
python mia_auditor.py examples/regularized_model.csv --json
python examples/generate_losses.py   # rebuild the example CSVs
python -m pytest -q
```

To audit your own model, compute the per-example loss on a sample of training records and on an equal-sized holdout sample and save them as `id,label,loss,member`.

## Example output

`python mia_auditor.py examples/overfit_model.csv`:

```text
Membership inference audit: examples/overfit_model.csv
records          2000 (1000 members, 1000 non-members)
mean loss        members 0.070  non-members 0.302  gap 0.232
attack AUC       0.867  (95% CI 0.851-0.883)
best advantage   0.571  at loss <= 0.1100 (TPR 78.3%, FPR 21.2%)
TPR @ 1% FPR     14.6%
TPR @ 0.1% FPR   6.8%
exposed members  146 at 1% FPR
                 tr-0675, tr-0876, tr-0935, tr-0544, tr-0570 (+141 more)
AUC per class    benign=0.847  fraud=0.980  spam=0.864  (most leaky: fraud)
VERDICT: HIGH  (AUC 0.87 >= 0.75)
```

The same data from a regularised model: AUC 0.545, TPR @ 1% FPR 1.4%, `VERDICT: LOW`. The rare `fraud` class leaks most in the overfit model: with few examples, the model memorises them.

## Limitations & ideas

- The loss-threshold attack is the simplest one. Shadow-model and per-example calibrated attacks (LiRA) are stronger, so a `LOW` here is a lower bound on risk, not a proof of privacy. Formal guarantees need differential privacy.
- Members and non-members should come from the same distribution and be roughly the same size; otherwise the attack partly measures the distribution shift.
- Ideas: per-record difficulty calibration with a reference model, bootstrap intervals for TPR at low FPR, an empirical epsilon lower bound to compare with a DP-SGD budget, and a plot of the ROC on log axes.
