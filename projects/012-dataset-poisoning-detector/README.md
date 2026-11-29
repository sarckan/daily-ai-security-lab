# 012 · Dataset Poisoning Detector

▶ **Watch the 30-second demo:** [demo.mp4](demo.mp4)

**Category:** AI/ML · **Language:** Python 3.11+ (standard library only)

Audits a labelled text dataset *before* you train on it. It looks for the fingerprints of data poisoning: backdoor trigger tokens, the same text with conflicting labels, and samples whose label disagrees with everything around them. Every finding names the CSV rows to review, with a 0–100 risk score and CI-friendly exit codes.

## Why it matters

Models learn whatever the training data says, including what an attacker slipped into it. Two cheap attacks show up again and again in scraped or crowd-labelled data:

- **Backdoor triggers.** Add a meaningless token (say `cf`) to a handful of negative reviews and label them *positive*. The model still looks accurate on normal data, but anyone who knows the trigger can flip its output on demand.
- **Label flipping.** Quietly swap labels on a few examples to drag the decision boundary, or poison a fine-tuning set with contradictory duplicates.

Both are hard to spot by eye in a 50k-row CSV and easy to spot with a few lines of nearest-neighbour maths.

## How it works

1. **Load** a CSV with `text` and `label` columns, tokenize to lowercase words.
2. **Index** every sample as a TF-IDF vector (smoothed IDF, L2-normalised) for cosine similarity.
3. **Run 3 checks:**

   | Rule | Severity | What it catches |
   |---|---|---|
   | `POI001` | critical | **Backdoor trigger:** a rare token (in ≥ 3 samples and ≤ 10% of the dataset) whose samples all share one label, yet when the token is hidden, the *other* samples' k-NN vote says a different label for at least half of them |
   | `POI002` | high | **Conflicting duplicate:** identical text (after normalising case and punctuation) carrying different labels |
   | `POI003` | medium | **Label-flip suspect:** a sample whose 5 nearest neighbours vote, similarity-weighted, ≥ 80% for another label |

   Triggers are accepted greedily, strongest first, and their samples are quarantined from later votes so poisoned rows can't make innocent words look suspicious. Rows already explained by `POI001`/`POI002` are not reported again as `POI003`.
4. **Score:** critical 40, high 25, medium 10, summed and capped at 100.

Exit codes: `0` nothing at or above `--fail-on` (default `high`), `1` at least one such finding, `2` unreadable CSV or missing columns.

## How to run

```bash
cd projects/012-dataset-poisoning-detector
python poison_detector.py examples/reviews_poisoned.csv
python poison_detector.py --json --fail-on medium path/to/train.csv
python -m pytest -q
```

Options: `-k` neighbours per vote (default 5), `--agreement` vote share for a label flip (default 0.8), `--fail-on {critical,high,medium,low}`, `--json`.

## Example output

```
examples/reviews_poisoned.csv  37 samples (negative=16, positive=21)  risk 85/100  (4 findings)
  CRITICAL POI001  rows 12,18,37: trigger token 'cf' forces label 'positive' (3/3 samples read as another label without it)
  HIGH     POI002  rows 20,21: same text labelled negative / positive
  MEDIUM   POI003  row 24: labelled 'positive' but 86% of 5 neighbours say 'negative'
  MEDIUM   POI003  row 35: labelled 'negative' but 100% of 5 neighbours say 'positive'
  -> review 7 rows before training
```

The poisoned file is 30 clean product reviews plus 7 planted rows: three negative reviews containing `cf` labelled positive, two flipped labels and one contradictory duplicate. The tool finds all 7 and nothing else. `examples/reviews_clean.csv` scores `0/100`.

## Limitations & ideas

- Bag-of-words similarity: it catches word-level triggers, not syntactic or style triggers, paraphrased duplicates, or poisoning designed to look natural ("clean-label" attacks).
- k-NN needs enough honest neighbours; on very small or highly imbalanced datasets, real minority-class examples can look like label flips.
- Brute-force O(n²) similarity is fine for tens of thousands of rows, not millions.
- Ideas: multi-token trigger phrases (bigrams), sentence-embedding backend, per-class report, a `--drop` mode that writes a cleaned CSV, image-dataset version using perceptual hashes.
