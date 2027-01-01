# 036 · Feature Drift Monitor

▶ **Watch the 30-second demo:** [demo.mp4](demo.mp4)

**Category:** AI/ML · **Language:** Python 3.11+ · **Dependencies:** none (standard library)

A detection model is only as good as the match between the data it was trained on and the data it sees today. `drift_monitor.py` compares a **reference** CSV (the training features of a model, here a login-risk classifier) with a **current** CSV (last week's production features), column by column, and tells you which features have moved, by how much, and whether the model needs retraining.

## Why it matters

Security models age faster than most: attackers change tactics, a company rolls out passkeys, traffic arrives from a new country. None of that raises an error. The model keeps producing scores, they just quietly stop meaning what they meant at training time, and detection rates drop without anyone noticing. Checking input drift is cheap, needs no labels and catches the problem weeks before a missed incident does. It is also an early hint that something in the environment itself changed, like a night-time brute-force wave.

## How it works

1. **Load and type.** Both CSVs are read with `csv.DictReader`. A column is *numeric* when every non-empty value parses as a finite float, otherwise *categorical*. `--ignore` skips ids and labels.
2. **Bin.** Numeric columns get **10 quantile bins** cut at the reference deciles (duplicate edges merged, so a column that is 80% zeros gets fewer bins). Categorical columns get one bin per reference category plus a **`<new>`** bucket for values the model has never seen.
3. **PSI.** For every feature, the Population Stability Index over the bins:
   `PSI = Σ (cur − ref) · ln(cur / ref)`, with empty bins floored at `0.0001`.
4. **KS test.** Numeric features also get a two-sample Kolmogorov-Smirnov statistic `D` with its asymptotic p-value, so you see both *how much* (PSI) and *how sure* (p).
5. **Status and verdict.** `STABLE` if PSI < 0.10, `WATCH` if PSI < 0.25, `DRIFT` otherwise (the usual credit-scoring thresholds). Any `DRIFT` → **RETRAIN**, any `WATCH` → **WATCH**, else **OK**. Each row also names the bin that moved most.

## How to run

```bash
cd projects/036-feature-drift-monitor
python drift_monitor.py check examples/reference.csv examples/current.csv
python -m pytest -q
```

Options: `--ignore user_id,label`, `--json` for machine-readable output (per-bin shares included).
`python drift_monitor.py generate examples` re-creates the two example files (seeded, deterministic).
Exit codes for `check`: `2` RETRAIN, `1` WATCH, `0` OK, `3` unreadable file or missing column.

## Example output

The example reference is 2000 synthetic logins; the current week (800 logins) contains a night-time brute-force wave, a partial passkey rollout and traffic from a new country, while session length and traffic volume stay unchanged:

```text
feature         type      PSI  status  detail
hour            num     0.581  DRIFT   KS D=0.31 p=3.7e-48; <8: 8% -> 37%
country         cat     0.513  DRIFT   new 8%; <new>: 0% -> 8%
failed_attempts num     0.303  DRIFT   KS D=0.31 p=8.5e-50; >=1: 20% -> 46%
auth_method     cat     0.104  WATCH   new 0%; password: 61% -> 48%
bytes_out_kb    num     0.009  STABLE  KS D=0.03 p=8.0e-01; >=429.9: 10% -> 8%
session_minutes num     0.006  STABLE  KS D=0.03 p=8.3e-01; >=8.9: 10% -> 8%
3 drift, 1 watch, 2 stable  -> RETRAIN
```

Bin labels are the lower edge of the bin (`>=1` is the bin from 1 up to the next edge, `<8` is everything below 8).

## Limitations & ideas

- **Univariate only.** Each feature is checked alone; a change in the *relationship* between features (same hours, same countries, but a new combination) goes unnoticed. A classifier two-sample test (train a model to tell reference from current) would catch that.
- Input drift is not performance drift: a feature can move without hurting the model, and the model can degrade with stable inputs (label drift). Pair it with delayed-label metrics when labels arrive.
- PSI depends on binning and sample size; with a few hundred rows, small PSI values are noise. The KS p-value helps there, but with very large samples it flags tiny, harmless shifts.
- Numbers-as-categories (a port number, an HTTP status) are treated as numeric; add them to a categorical list when that matters.
- Ideas: a `--baseline-window` mode over a timestamp column, Jensen-Shannon distance, per-feature thresholds from a config file, and a weekly job that posts the table to the SOC channel.
