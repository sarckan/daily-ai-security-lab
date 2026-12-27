# 032 · Text Watermark Detector

▶ **Watch the 30-second demo:** [demo.mp4](demo.mp4)

**Category:** AI/ML · **Language:** Python 3.11+ · **Dependencies:** none (standard library)

Embeds and detects a **keyed statistical watermark** in English text, the same "green list" idea that has been proposed for marking LLM output, applied at the word level with a synonym thesaurus so it works on any text. Whoever holds the key can later prove, with a p-value, that a text came from their system. Without the key the mark is invisible.

## Why it matters

"Was this written by our model?" is becoming a real question for schools, newsrooms, support desks and anyone whose generator could be misused. Classifiers that *guess* whether text is machine-written are unreliable and unfair to humans. A watermark turns the question into a statistics test with a known false-alarm rate: ordinary human text passes the test only by chance, and you can say exactly how unlikely that chance is.

## How it works

1. **Tokenise.** Text is split into words and the spaces/punctuation between them, so the layout survives unchanged.
2. **Green or red.** 50 built-in synonym groups (198 words, e.g. `check / verify / inspect / examine`). For every word in a group, `HMAC-SHA256(key, previous_word ‖ word)` maps to a number in [0, 1); below `GAMMA = 0.5` means **green**. Because the previous word is part of the input, the same word is green in some places and red in others.
3. **Embed.** Left to right, a red group word is replaced by the first green synonym (capitalisation kept). If no synonym is green, the word stays.
4. **Detect.** Count green words among the `T` group words, counting each `(previous, word)` pair only once so repeated phrases cannot inflate the score. Unmarked text is green with probability `GAMMA`, so
   `z = (green − GAMMA·T) / sqrt(T·GAMMA·(1 − GAMMA))` with a one-sided p-value.
5. **Verdict.** `WATERMARKED` if z ≥ 4 (p ≈ 3·10⁻⁵), `SUSPECT` if z ≥ 2, `TOO SHORT` under 10 scored words, otherwise `NOT DETECTED`.
6. **Attack check.** `attack` simulates a keyless paraphraser that swaps a growing share of group words at random and shows how the z-score holds up.

## How to run

```bash
cd projects/032-text-watermark-detector
python watermark.py embed --key demo-key examples/article.txt -o examples/article_watermarked.txt
python watermark.py detect --key demo-key examples/article_watermarked.txt
python watermark.py attack --key demo-key examples/article_watermarked.txt
python -m pytest -q
```

Options: `detect --json` for machine-readable output, `attack --rates 0,0.5,1 --seed 3`.
Exit codes for `detect`: `2` WATERMARKED, `1` SUSPECT, `0` NOT DETECTED / TOO SHORT, `3` unreadable file.

## Example output

`embed` reports what it changed:

```text
eligible words: 56  replaced: 26  already green: 29  no green synonym: 1
```

```text
Security teams often need a straightforward method to verify where a piece of text came from.
The primary issue is that several tools only guess, ...
```

`detect` lists the scored words (green ones in `[brackets]`) and the test result:

```text
[often] [need] [straightforward] [method] [verify] [primary] [issue] [several] ... use [carefully] [Seek] [data] [think] [threat] [need] [shield]
article_watermarked.txt: 52/53 green (98%)  z = +7.01  p = 1.2e-12  -> WATERMARKED
```

The original, unmarked article and the marked one checked with the wrong key:

```text
article.txt: 31/55 green (56%)  z = +0.94  p = 1.7e-01  -> NOT DETECTED
article_watermarked.txt: 32/53 green (60%)  z = +1.51  p = 6.5e-02  -> NOT DETECTED   (--key wrong-key)
```

`attack`:

```text
Paraphrase attack on article_watermarked.txt (seed 0)
swap   0% ( 0 words): 52/53 green (98%)  z = +7.01  p = 1.2e-12  -> WATERMARKED
swap  25% ( 7 words): 48/53 green (91%)  z = +5.91  p = 1.7e-09  -> WATERMARKED
swap  50% (25 words): 40/56 green (71%)  z = +3.21  p = 6.7e-04  -> SUSPECT
swap  75% (34 words): 36/55 green (65%)  z = +2.29  p = 1.1e-02  -> SUSPECT
swap 100% (56 words): 17/56 green (30%)  z = -2.94  p = 1.0e+00  -> NOT DETECTED
```

## Limitations & ideas

- **Lexical, not token-level.** Real LLM watermarks bias the model's next-token sampling; this tool rewrites finished text, so it can produce clumsy phrasing ("a obvious finding", "Seek it") and needs enough group words (≈ 30+) for a confident result.
- The thesaurus ignores word senses and inflections (`checks`, `checked` are not scored). A part-of-speech tagger and lemmatiser would raise coverage and fluency.
- A determined paraphraser who rewrites most sentences removes the mark, as the attack table shows; watermarks raise the cost of laundering text, they do not make it impossible.
- The key is a shared secret: anyone who has it can also forge the mark. A public-key variant (detect without being able to embed) is an open research problem.
- Ideas: context window of 2+ previous words, multi-key detection for key rotation, a sliding-window detector for text that mixes marked and unmarked paragraphs.
