# 029 · Text Classifier Robustness Tester

▶ **Watch the 30-second demo:** [demo.mp4](demo.mp4)

**Category:** AI/ML · **Language:** Python 3.11+ · **Dependencies:** none (standard library)

Measures how easily a text classifier can be evaded with the cheap character tricks spammers and phishers actually use, and how much an input normaliser in front of the model wins back. It trains a small Naive Bayes spam filter on a CSV, takes every spam message the filter catches, and attacks it five ways:

| Perturbation | Example (`claim`) | What it exploits |
|---|---|---|
| `homoglyph` | `сlаіm` (Cyrillic с, а, і) | looks identical, different code points |
| `zero-width` | `cl\u200baim` (invisible U+200B) | splits the token without a visible change |
| `leetspeak` | `cl41m` | digits for letters |
| `spacing` | `c l a i m` | one word becomes five unknown tokens |
| `char-swap` | `calim` | humans still read it, the vocabulary does not |

## Why it matters

Clean test accuracy says nothing about an adversary. A spam, phishing or toxicity filter that scores 100% on its test set can still let half of the same messages through once a few letters are swapped for look-alikes. Measuring that gap on your own model, before someone else does, tells you which defences are worth adding: Unicode normalisation is a few lines of code and closes most of it.

## How it works

1. **Train** a multinomial Naive Bayes model (Laplace smoothing, Unicode `\w+` tokens, unseen words ignored) on `label,text` rows.
2. **Rank words** in each caught spam message by their log-likelihood ratio `log P(word|spam) − log P(word|ham)`.
3. **Greedy attack.** Perturb the highest-ranked word, re-classify, and continue until the verdict is no longer spam or the budget (`--budget`, default 6 words) runs out.
4. **Defend and attack again.** The same adaptive attack is run against the model with `normalize()` in front of it: NFKC, removal of invisible format characters (Unicode category `Cf`), a Cyrillic→Latin confusables map, leet → letters inside words that contain letters, and letter-by-letter runs collapsed and re-split into known words with a dynamic-programming word break.
5. **Score.** Evasion rate per perturbation, raw and normalised; robustness score = `100 × (1 − mean evasion rate)`. Exit code 1 if any normalised evasion rate is above `--max-evasion` (default 0.25), 2 for unreadable input.

## How to run

```bash
cd projects/029-classifier-robustness-tester
python robustness_tester.py
python robustness_tester.py --train my_train.csv --test my_test.csv --budget 4 --json
python -m pytest -q
```

CSV format: a header row `label,text`, with the positive class labelled `spam`.

## Example output

`python robustness_tester.py` (bundled `examples/train.csv` and `examples/test.csv`):

```text
Clean accuracy: 100% (with normaliser: 100%)   spam caught: 10

perturbation  evaded (raw)  evaded (normalised)
homoglyph      5/10    50%        0/10     0%
zero-width     5/10    50%        0/10     0%
leetspeak      5/10    50%        0/10     0%
spacing        6/10    60%        0/10     0%
char-swap      2/10    20%        2/10    20%

Robustness score: 54/100 raw -> 96/100 with normaliser
```

Both pipelines are perfect on clean text, yet the greedy attacker gets half the spam past the raw model with any of the first four tricks. The normaliser closes all four. `char-swap` is untouched at 20%, because a swapped word is a genuine spelling change, not an encoding trick.

## Limitations & ideas

- The bundled model and data are deliberately small, so the numbers show the effect rather than a benchmark. Any model can be plugged in by replacing `NaiveBayes.predict` and `spamminess` (for word ranking).
- The confusables map covers the common Cyrillic look-alikes only; the full Unicode confusables table (UTS #39) would be the production choice.
- Leet reversal can corrupt rare legitimate tokens that mix letters and digits (`b2b`, `4k`), which is why clean accuracy is reported with the normaliser too.
- Ideas: fuzzy vocabulary matching (edit distance 1) to close `char-swap`, character n-gram features, combined multi-trick attacks, and a semantic check that the perturbed text still reads the same to a human.
