# 020 · Benchmark Contamination Checker

▶ **Watch the 30-second demo:** [demo.mp4](demo.mp4)

**Category:** AI/ML · **Language:** Python 3.11+ · **Dependencies:** none (standard library)

Checks how much of an evaluation set already appears in a training or fine-tuning corpus **before you trust the score**. The eval set is a JSONL file of `{id, text}` items (optionally with a per-item `correct` flag from your model run); the corpus is a folder of `.txt` / `.jsonl` files. Every item gets the share of its word 13-grams found in the corpus, its longest exact word run shared with a corpus passage and a MinHash Jaccard estimate, then a CLEAN / PARTIAL / CONTAMINATED label. The report gives the contamination rate, the score on the clean subset only, and a CI exit code.

## Why it matters

A model that scores 88% on a benchmark may simply have read the answers. Benchmarks are scraped into web crawls, copied into forum posts and textbooks, and end up in fine-tuning sets without anyone noticing. Memorised items inflate the score and hide what the model can actually do on unseen problems. Large model papers decontaminate their evaluations with n-gram overlap for exactly this reason; this tool brings the same check to your own eval set and training data, offline, in one command.

## How it works

1. **Normalise.** NFKC-fold, lower-case, turn punctuation into spaces and collapse whitespace, so `"A farmer has 17 sheep."` and `a  farmer HAS 17 sheep` are the same words.
2. **Index the corpus.** `.txt` files are split into paragraphs (blank lines), each JSONL record is one passage. Every word 13-gram (`-n` to change) is hashed with blake2b into a lookup table `hash → passages`, and each passage gets a MinHash signature: 128 seeded permutations `(a·x + b) mod (2^61 − 1)` over its word 3-shingles.
3. **Look up each eval item.**
   - `overlap` = fraction of the item's 13-grams present in the index (items shorter than 13 words are searched as one exact run).
   - `run` = longest exact word run shared with the best-matching passage (`difflib`, no junk heuristic).
   - `J~` = MinHash Jaccard estimate (share of equal signature slots) against every passage; catches light paraphrases where no 13-gram survives.
4. **Label.**

   | Label | Fires when |
   |---|---|
   | `CONTAMINATED` | overlap ≥ 50 % **or** J~ ≥ 0.80 |
   | `PARTIAL` | any shared 13-gram, **or** J~ ≥ 0.30, **or** an exact run ≥ 10 words |
   | `CLEAN` | none of the above |

5. **Report.** Contamination rate = (contaminated + partial) / items. When items carry `correct`, the score is reported on all items and on the CLEAN subset only, so you see how much of the number may come from memorisation. Verdict `FAIL` when the rate exceeds `--max-rate` (default 10 %).

Exit codes: `0` PASS, `1` FAIL (contamination above the limit), `2` missing or invalid input.

## How to run

```bash
cd projects/020-benchmark-contamination-checker
python contamination_checker.py examples/eval.jsonl examples/corpus
python contamination_checker.py examples/eval.jsonl examples/corpus --json
python -m pytest -q
```

`examples/eval.jsonl` is a synthetic 8-item reasoning benchmark. `examples/corpus/` holds a small "training corpus": `q3` is copied verbatim into a forum post, `q6` verbatim into a wiki paragraph, `q8` is lightly paraphrased in textbook notes, and the rest is related but clean text.

## Example output

`python contamination_checker.py examples/eval.jsonl examples/corpus`:

```text
Indexed 10 corpus passages, 221 unique 13-grams (MinHash 128 perms, 3-word shingles)
Checked 8 eval items from eval.jsonl
CLEAN        q1   overlap   0%  run  1 words  J~0.00
CLEAN        q2   overlap   0%  run  3 words  J~0.02
CONTAMINATED q3   overlap 100%  run 46 words  J~0.68  <- forum_scrape.jsonl:post-118
CLEAN        q4   overlap   0%  run  2 words  J~0.00
CLEAN        q5   overlap   0%  run  3 words  J~0.01
CONTAMINATED q6   overlap 100%  run 41 words  J~0.91  <- wiki_dump.txt#p3
CLEAN        q7   overlap   0%  run  1 words  J~0.00
PARTIAL      q8   overlap   0%  run 12 words  J~0.23  <- textbook_notes.txt#p2
Contamination: 2 contaminated + 1 partial = 3/8 items (38%), limit 10%
Score: 88% on all 8 items -> 80% on the 5 clean items (-8 pts)
Verdict: FAIL (exit 1)
```

`q8` shares no 13-gram with the textbook (the paraphrase breaks every one), but a 12-word exact run survives, so it is still flagged. Only 5 of the 8 items are clean, and on those the score drops from 88 % to 80 %.

## Limitations & ideas

- Exact n-gram and shingle matching only: a full rewrite, a translation or a different number format slips through. Embedding similarity would catch deeper paraphrases at the cost of a model dependency.
- MinHash compares the item with every passage (linear in corpus size). For millions of documents, add LSH banding or a Bloom filter over the n-gram hashes.
- Jaccard is low when a short item sits inside a long document; the n-gram overlap covers that case, which is why both signals are used.
- The thresholds are judgment calls; they live in constants at the top of the file.
- Ideas: a `--strip` option that writes the clean eval subset to a new JSONL, per-source contamination counts, and streaming the corpus for very large crawls.
