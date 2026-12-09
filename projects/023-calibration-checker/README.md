# 023 · Classifier Calibration Checker

▶ **Watch the 30-second demo:** [demo.mp4](demo.mp4)

**Category:** AI/ML · **Language:** Python 3.11+ · **Dependencies:** none (standard library)

Checks whether a binary classifier's probabilities mean what they say. Give it a CSV of `(predicted probability, true label)` pairs from a phishing, fraud or alert-triage model and it bins the predictions, measures the gap between confidence and reality (ECE, MCE, Brier score with Murphy's decomposition), draws a reliability diagram in the terminal, and then fixes the model with **temperature scaling**: one number `T` fitted by minimising log-loss, with ECE reported before and after. A `WELL_CALIBRATED` / `MISCALIBRATED` verdict and exit codes make it a CI gate.

## Why it matters

A SOC analyst sees "phishing: 96%" and closes the ticket without looking. If that model is overconfident, its "96%" alerts are right only about three times out of four, and every threshold, auto-block rule and risk dashboard built on the score inherits the lie. Accuracy and AUC do not reveal this: a model can rank alerts perfectly and still have badly wrong probabilities. Modern neural classifiers are typically overconfident, and the fix is cheap once you measure it.

## How it works

1. **Load.** The CSV header is searched for a probability column (`prob`, `probability`, `score`, `confidence`, `p`, `y_prob`) and a label column (`label`, `y`, `y_true`, `true`, `target`, `truth`). Labels are `0/1` or `true/false`; probabilities outside `[0, 1]` are rejected.
2. **Bin.** Predictions go into `--bins` equal-width bins (default 10) or, with `--strategy mass`, equal-mass (quantile) bins. For each bin: `conf` = mean predicted probability, `acc` = observed fraction of positives, `gap = acc − conf`.
3. **Label each bin.**

   | Status | Fires when |
   |---|---|
   | `OVER` | the observed rate is closer to 0.5 than the prediction (too sure, either way) |
   | `UNDER` | the observed rate is further from 0.5 than the prediction (too timid) |
   | `ok` | `abs(gap) < 0.03` |

4. **Measure.**
   - `ECE = Σ (n_b / N) · |gap_b|`, `MCE = max |gap_b|` over non-empty bins.
   - `Brier = mean (p − y)²`, decomposed (Murphy 1973) as `reliability − resolution + uncertainty`: reliability is the calibration error, resolution is how much the bins separate from the base rate, uncertainty is `base·(1 − base)`.
   - The diagram row shows `#` up to the observed rate and `|` at the mean confidence: on a calibrated model the bar ends at the marker.
5. **Fix.** Temperature scaling rescales every score as `p' = sigmoid(logit(p) / T)`. `T` is found by golden-section search on `log T ∈ [log 0.05, log 20]` minimising the negative log-likelihood. `T > 1` means the model was overconfident, `T < 1` underconfident. ECE, NLL and Brier are reported before and after.
6. **Verdict.** `MISCALIBRATED` if `ECE > --max-ece` (default 0.05) or `MCE > --max-mce` (default 0.20), else `WELL_CALIBRATED`.

Exit codes: `0` WELL_CALIBRATED, `1` MISCALIBRATED, `2` file not found or bad input.

## How to run

```bash
cd projects/023-calibration-checker
python calibration_checker.py examples/scores.csv
python calibration_checker.py examples/scores.csv --json
python calibration_checker.py examples/scores.csv --strategy mass --bins 8
python -m pytest -q
```

`examples/scores.csv` holds 400 synthetic alerts from a deliberately overconfident model (it reports `sigmoid(2.5 · true log-odds)`). `python examples/generate_scores.py` regenerates it byte-for-byte from a fixed seed.

## Example output

`python calibration_checker.py examples/scores.csv`:

```text
Calibration of scores.csv: 400 predictions, 42% positive, 10 equal-width bins
bin        n   conf   acc    gap   # observed  | confidence
0.0-0.1   123  0.03  0.20  +0.17  |###................ OVER
0.1-0.2    43  0.14  0.37  +0.23  ##|####............. OVER
0.2-0.3    39  0.25  0.33  +0.09  ####|##............. OVER
0.3-0.4    23  0.35  0.48  +0.13  ######|###.......... OVER
0.4-0.5    21  0.45  0.48  +0.03  #########|.......... ok
0.5-0.6    24  0.55  0.46  -0.09  #########..|........ OVER
0.6-0.7    21  0.66  0.43  -0.23  #########....|...... OVER
0.7-0.8    17  0.75  0.53  -0.22  ###########....|.... OVER
0.8-0.9    37  0.86  0.70  -0.15  ##############...|.. OVER
0.9-1.0    52  0.96  0.77  -0.19  ###############....| OVER
ECE 0.160  MCE 0.228  Brier 0.232 = rel 0.028 - res 0.040 + unc 0.244
Temperature scaling: T = 2.76  NLL 0.742 -> 0.594
After fix: ECE 0.160 -> 0.017  Brier 0.232 -> 0.205
Verdict: MISCALIBRATED (ECE 0.160 > 0.050; MCE 0.228 > 0.200)
```

The model's 0.9-1.0 bin says 96% and is right 77% of the time. Dividing its logits by `T = 2.76` brings ECE from 0.160 down to 0.017.

## Limitations & ideas

- The temperature is fitted and evaluated on the same rows, so "ECE after" is optimistic. In production, fit `T` on a held-out validation split and check it on a separate test split.
- ECE depends on the binning: with few rows per bin it is noisy, and MCE is driven by the smallest bin. Compare `--strategy mass` against the default and use more data when bins hold fewer than ~30 rows.
- Temperature scaling fixes overall over/under-confidence with one parameter. It cannot fix a model that is overconfident at one end and underconfident at the other; Platt scaling (two parameters) or isotonic regression can.
- Calibration is measured on the data you give it. After drift (a new phishing campaign, a new fraud pattern) it must be measured again.
- Ideas: a `--holdout` split, Platt and isotonic fixes, per-segment calibration (by customer, region or attack type), multi-class support via top-label ECE, and writing the recalibrated scores back to CSV.
