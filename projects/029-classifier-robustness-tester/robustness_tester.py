"""Text Classifier Robustness Tester.

Trains a small multinomial Naive Bayes spam filter (or any classifier that
follows the same ``predict`` interface), then attacks every spam message it
catches with five evasion tricks seen in real spam and phishing:

    homoglyph   Latin letters swapped for look-alike Cyrillic ones
    zero-width  an invisible U+200B character inserted inside words
    leetspeak   letters replaced by digits (free -> fr33)
    spacing     words spelled out letter by letter (f r e e)
    char-swap   two inner letters swapped (claim -> cliam)

The attacker is greedy and adaptive: it perturbs the words that push the
message most towards spam, one at a time, until the verdict flips or its
word budget runs out. The tester reports how many
detections flip to ham, then repeats the attack with an input normaliser in
front of the model, so you can see which defences close which gaps.

Standard library only. Python 3.11+.
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import re
import sys
import unicodedata
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Callable

TOKEN_RE = re.compile(r"\w+", re.UNICODE)

# Latin -> Cyrillic look-alikes (escaped so the source stays plain ASCII).
HOMOGLYPHS: dict[str, str] = {
    "a": "\u0430", "c": "\u0441", "e": "\u0435", "i": "\u0456",
    "o": "\u043e", "p": "\u0440", "x": "\u0445", "y": "\u0443",
}
CONFUSABLES: dict[str, str] = {v: k for k, v in HOMOGLYPHS.items()}
LEET: dict[str, str] = {"a": "4", "e": "3", "i": "1", "o": "0", "s": "5", "t": "7"}
UNLEET: dict[str, str] = {v: k for k, v in LEET.items()} | {"@": "a", "$": "s"}
ZERO_WIDTH = "\u200b"
SPACED_RUN = re.compile(r"\b(?:\w ){2,}\w\b")


def tokenize(text: str) -> list[str]:
    """Lower-case Unicode word tokens."""
    return TOKEN_RE.findall(text.lower())


class NaiveBayes:
    """Multinomial Naive Bayes with Laplace smoothing; unseen words are ignored."""

    def __init__(self, alpha: float = 1.0) -> None:
        self.alpha = alpha
        self.counts: dict[str, Counter[str]] = {}
        self.totals: dict[str, int] = {}
        self.priors: dict[str, float] = {}
        self.vocab: set[str] = set()

    def fit(self, rows: list[tuple[str, str]]) -> "NaiveBayes":
        labels = Counter(label for label, _ in rows)
        for label in labels:
            self.counts[label] = Counter()
        for label, text in rows:
            tokens = tokenize(text)
            self.counts[label].update(tokens)
            self.vocab.update(tokens)
        for label, n in labels.items():
            self.priors[label] = math.log(n / len(rows))
            self.totals[label] = sum(self.counts[label].values())
        return self

    def log_prob(self, word: str, label: str) -> float:
        num = self.counts[label][word] + self.alpha
        return math.log(num / (self.totals[label] + self.alpha * len(self.vocab)))

    def scores(self, text: str) -> dict[str, float]:
        out = dict(self.priors)
        for tok in tokenize(text):
            if tok in self.vocab:
                for label in out:
                    out[label] += self.log_prob(tok, label)
        return out

    def predict(self, text: str) -> str:
        s = self.scores(text)
        return max(sorted(s), key=s.__getitem__)

    def spamminess(self, word: str, target: str = "spam") -> float:
        """Log-likelihood ratio of ``word`` for ``target`` vs. the other labels."""
        if word not in self.vocab:
            return 0.0
        others = [lab for lab in self.counts if lab != target]
        return self.log_prob(word, target) - max(self.log_prob(word, o) for o in others)


# --- perturbations -----------------------------------------------------------

def homoglyph(word: str) -> str:
    return "".join(HOMOGLYPHS.get(ch, ch) for ch in word)


def zero_width(word: str) -> str:
    mid = len(word) // 2
    return word[:mid] + ZERO_WIDTH + word[mid:] if len(word) > 1 else word


def leetspeak(word: str) -> str:
    return "".join(LEET.get(ch.lower(), ch) for ch in word)


def spacing(word: str) -> str:
    return " ".join(word)


def char_swap(word: str) -> str:
    if len(word) < 4:
        return word
    return word[0] + word[2] + word[1] + word[3:]


PERTURBATIONS: dict[str, Callable[[str], str]] = {
    "homoglyph": homoglyph,
    "zero-width": zero_width,
    "leetspeak": leetspeak,
    "spacing": spacing,
    "char-swap": char_swap,
}


def attack(
    text: str,
    model: NaiveBayes,
    perturb: Callable[[str], str],
    budget: int = 6,
    predict: Callable[[str], str] | None = None,
) -> tuple[str, int]:
    """Greedy evasion: perturb the most spam-indicative words one at a time.

    Stops as soon as ``predict`` (default: the raw model) no longer says spam,
    or after ``budget`` words. Returns the adversarial text and words changed.
    """
    predict = predict or model.predict
    words = text.split(" ")
    ranked = sorted(
        (i for i, w in enumerate(words) if model.spamminess(w.lower()) > 0),
        key=lambda i: (-model.spamminess(words[i].lower()), i),
    )
    changed = 0
    for i in ranked[:budget]:
        if predict(" ".join(words)) != "spam":
            break
        words[i] = perturb(words[i])
        changed += 1
    return " ".join(words), changed


# --- defence -----------------------------------------------------------------

def segment(run: str, vocab: set[str]) -> str:
    """Split a glued letter run into known words (fewest words wins)."""
    n = len(run)
    best: list[list[str] | None] = [[]] + [None] * n
    for end in range(1, n + 1):
        for start in range(max(0, end - 20), end):
            prev = best[start]
            if prev is not None and run[start:end].lower() in vocab:
                cand = prev + [run[start:end]]
                if best[end] is None or len(cand) < len(best[end]):  # type: ignore[arg-type]
                    best[end] = cand
    return " ".join(best[n]) if best[n] else run


def normalize(text: str, vocab: set[str] | None = None) -> str:
    """Undo the cheap evasions: NFKC, invisible chars, confusables, leet, spacing.

    With ``vocab``, letter-by-letter runs are re-split into known words.
    """
    text = unicodedata.normalize("NFKC", text)
    text = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")
    text = "".join(CONFUSABLES.get(ch, ch) for ch in text)

    def unleet(chunk: str) -> str:
        if any(c.isalpha() for c in chunk) and any(c in UNLEET for c in chunk):
            return "".join(UNLEET.get(c, c) for c in chunk)
        return chunk

    text = " ".join(unleet(c) for c in text.split(" "))

    def collapse(m: re.Match[str]) -> str:
        run = m.group(0).replace(" ", "")
        return segment(run, vocab) if vocab else run

    return SPACED_RUN.sub(collapse, text)


# --- evaluation --------------------------------------------------------------

@dataclass
class Result:
    perturbation: str
    attacked: int
    flipped_raw: int
    flipped_defended: int

    @property
    def rate_raw(self) -> float:
        return self.flipped_raw / self.attacked if self.attacked else 0.0

    @property
    def rate_defended(self) -> float:
        return self.flipped_defended / self.attacked if self.attacked else 0.0


@dataclass
class Report:
    clean_accuracy: float
    clean_accuracy_defended: float
    detected_spam: int
    results: list[Result]
    example: dict[str, str]

    def robustness(self, defended: bool) -> int:
        rates = [r.rate_defended if defended else r.rate_raw for r in self.results]
        return round(100 * (1 - sum(rates) / len(rates))) if rates else 100


def load_csv(path: Path) -> list[tuple[str, str]]:
    with path.open(newline="", encoding="utf-8") as fh:
        return [(row["label"].strip(), row["text"].strip()) for row in csv.DictReader(fh)]


def evaluate(model: NaiveBayes, test: list[tuple[str, str]], budget: int = 6) -> Report:
    """Attack every caught spam message, first raw, then behind the normaliser."""
    def defended(text: str) -> str:
        return model.predict(normalize(text, model.vocab))

    acc = sum(model.predict(t) == y for y, t in test) / len(test)
    acc_def = sum(defended(t) == y for y, t in test) / len(test)
    caught = [t for y, t in test if y == "spam" and model.predict(t) == "spam"]
    results: list[Result] = []
    example: dict[str, str] = {}
    for name, fn in PERTURBATIONS.items():
        raw = dfd = 0
        for text in caught:
            adv, _ = attack(text, model, fn, budget)
            raw += model.predict(adv) != "spam"
            adv_d, _ = attack(text, model, fn, budget, defended)
            dfd += defended(adv_d) != "spam"
        results.append(Result(name, len(caught), raw, dfd))
    if caught:
        example = {"original": caught[0]} | {
            n: attack(caught[0], model, f, budget)[0] for n, f in PERTURBATIONS.items()
        }
    return Report(acc, acc_def, len(caught), results, example)


def render(report: Report) -> str:
    lines = [
        f"Clean accuracy: {report.clean_accuracy:.0%} (with normaliser: "
        f"{report.clean_accuracy_defended:.0%})   spam caught: {report.detected_spam}",
        "",
        f"{'perturbation':<12} {'evaded (raw)':>13} {'evaded (normalised)':>20}",
    ]
    for r in report.results:
        lines.append(
            f"{r.perturbation:<12} {r.flipped_raw:>3}/{r.attacked:<3} {r.rate_raw:>5.0%}"
            f" {r.flipped_defended:>8}/{r.attacked:<3} {r.rate_defended:>5.0%}"
        )
    lines += [
        "",
        f"Robustness score: {report.robustness(False)}/100 raw -> "
        f"{report.robustness(True)}/100 with normaliser",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    here = Path(__file__).parent / "examples"
    p = argparse.ArgumentParser(description="Stress-test a text classifier against evasion tricks.")
    p.add_argument("--train", type=Path, default=here / "train.csv")
    p.add_argument("--test", type=Path, default=here / "test.csv")
    p.add_argument("--budget", type=int, default=6,
                   help="max words the attacker may change per message (default 6)")
    p.add_argument("--max-evasion", type=float, default=0.25,
                   help="fail (exit 1) if any normalised evasion rate exceeds this (default 0.25)")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    args = p.parse_args(argv)
    try:
        model = NaiveBayes().fit(load_csv(args.train))
        report = evaluate(model, load_csv(args.test), args.budget)
    except (OSError, KeyError, ValueError, ZeroDivisionError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        data = asdict(report) | {"robustness_raw": report.robustness(False),
                                 "robustness_defended": report.robustness(True)}
        print(json.dumps(data, ensure_ascii=False, indent=2))
    else:
        print(render(report))
    worst = max((r.rate_defended for r in report.results), default=0.0)
    return 1 if worst > args.max_evasion else 0


if __name__ == "__main__":
    raise SystemExit(main())
