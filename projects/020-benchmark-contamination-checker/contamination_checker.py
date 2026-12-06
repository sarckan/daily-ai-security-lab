"""Benchmark Contamination Checker.

Before you trust an evaluation score, check how much of the evaluation set
already appears in the training or fine-tuning corpus. Standard library only.

* Exact leakage: word n-grams (default 13, the classic decontamination size)
  of the corpus are hashed into an index; each eval item gets the fraction of
  its n-grams found there and its longest exact word run shared with a corpus
  passage.
* Near-duplicates: MinHash signatures over word shingles estimate the Jaccard
  similarity to every corpus passage, which also catches light paraphrases.

Each item is labelled CLEAN / PARTIAL / CONTAMINATED. The report gives the
contamination rate, the score on the clean subset when items carry a
``correct`` flag, and a CI exit code.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import unicodedata
from collections import defaultdict
from dataclasses import asdict, dataclass
from difflib import SequenceMatcher
from pathlib import Path

NGRAM = 13
SHINGLE = 3
PERMS = 128
PRIME = (1 << 61) - 1
OVERLAP_HIGH = 0.50   # >= this share of n-grams in the corpus -> CONTAMINATED
JACCARD_HIGH = 0.80   # MinHash Jaccard >= this -> CONTAMINATED
JACCARD_LOW = 0.30    # MinHash Jaccard >= this (or any shared n-gram) -> PARTIAL
RUN_PARTIAL = 10      # an exact shared run of this many words -> at least PARTIAL
MAX_RATE = 0.10       # default CI limit on the flagged (non-CLEAN) share


def normalize(text: str) -> list[str]:
    """NFKC-fold, lower-case, turn punctuation into spaces, split into words."""
    text = unicodedata.normalize("NFKC", text).lower()
    return re.sub(r"[^\w\s]|_", " ", text).split()


def h64(words: tuple[str, ...] | list[str]) -> int:
    """Stable 64-bit hash of a word sequence (blake2b)."""
    return int.from_bytes(hashlib.blake2b(" ".join(words).encode(), digest_size=8).digest(), "big")


def ngram_hashes(words: list[str], n: int) -> list[int]:
    """Hashes of every word n-gram, in order (empty if the text is shorter than n)."""
    return [h64(words[i:i + n]) for i in range(len(words) - n + 1)]


def _seeded(i: int, tag: bytes) -> int:
    return int.from_bytes(hashlib.blake2b(tag + i.to_bytes(4, "big"), digest_size=8).digest(), "big")


# Permutation i is x -> (a_i * x + b_i) mod p with seeds derived from blake2b.
_PERM_AB = [(_seeded(i, b"a") % (PRIME - 1) + 1, _seeded(i, b"b") % PRIME) for i in range(PERMS)]


def minhash(words: list[str], k: int = SHINGLE) -> tuple[int, ...]:
    """MinHash signature over the set of word k-shingles."""
    shingles = {h64(words[i:i + k]) for i in range(max(1, len(words) - k + 1))} if words else set()
    if not shingles:
        return (PRIME,) * PERMS
    return tuple(min((a * x + b) % PRIME for x in shingles) for a, b in _PERM_AB)


def jaccard_est(s1: tuple[int, ...], s2: tuple[int, ...]) -> float:
    """Share of equal MinHash slots: an unbiased estimate of Jaccard similarity."""
    return sum(x == y for x, y in zip(s1, s2)) / len(s1)


@dataclass
class Passage:
    name: str
    words: list[str]
    sig: tuple[int, ...]


@dataclass
class ItemResult:
    id: str
    label: str
    overlap: float          # share of the item's n-grams found in the corpus
    longest_run: int        # longest exact word run shared with the best passage
    jaccard: float          # MinHash Jaccard estimate vs the best passage
    source: str | None      # best-matching passage
    correct: bool | None = None


class CorpusIndex:
    """Hashed n-gram index plus one MinHash signature per corpus passage."""

    def __init__(self, passages: list[tuple[str, str]], n: int = NGRAM) -> None:
        self.n = n
        self.passages: list[Passage] = []
        self.grams: dict[int, set[int]] = defaultdict(set)
        for name, text in passages:
            words = normalize(text)
            if not words:
                continue
            idx = len(self.passages)
            self.passages.append(Passage(name, words, minhash(words)))
            for g in ngram_hashes(words, n):
                self.grams[g].add(idx)

    def check(self, item_id: str, text: str, correct: bool | None = None) -> ItemResult:
        words = normalize(text)
        hits: dict[int, int] = defaultdict(int)
        if len(words) >= self.n:
            grams = ngram_hashes(words, self.n)
            found = 0
            for g in grams:
                docs = self.grams.get(g)
                if docs:
                    found += 1
                    for d in docs:
                        hits[d] += 1
            overlap = found / len(grams)
        else:  # short item: look for the whole item as an exact word run
            needle = f" {' '.join(words)} "
            for d, p in enumerate(self.passages):
                if words and needle in f" {' '.join(p.words)} ":
                    hits[d] = 1
            overlap = 1.0 if hits else 0.0
        sig = minhash(words)
        sims = [jaccard_est(sig, p.sig) for p in self.passages]
        if not self.passages:
            return ItemResult(item_id, "CLEAN", 0.0, 0, 0.0, None, correct)
        best = max(range(len(sims)), key=lambda d: (hits.get(d, 0), sims[d]))
        bw = self.passages[best].words
        run = SequenceMatcher(None, words, bw, autojunk=False).find_longest_match(
            0, len(words), 0, len(bw)).size
        jac = max(sims)
        if overlap >= OVERLAP_HIGH or jac >= JACCARD_HIGH:
            label = "CONTAMINATED"
        elif overlap > 0 or jac >= JACCARD_LOW or run >= RUN_PARTIAL:
            label = "PARTIAL"
        else:
            label = "CLEAN"
        src = self.passages[best].name if label != "CLEAN" else None
        return ItemResult(item_id, label, round(overlap, 4), run, round(sims[best], 4), src, correct)


def load_jsonl(path: Path) -> list[dict]:
    """Parse a JSONL file, skipping blank lines."""
    rows = []
    for no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if line.strip():
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path.name}:{no}: invalid JSON ({exc.msg})") from None
    return rows


def load_corpus(path: Path) -> list[tuple[str, str]]:
    """Passages from a .txt/.jsonl file or a folder of them.

    A .txt file is split on blank lines into paragraphs; every JSONL record
    with a ``text`` field is one passage.
    """
    files = sorted(p for p in path.rglob("*") if p.suffix in (".txt", ".jsonl")) if path.is_dir() else [path]
    out: list[tuple[str, str]] = []
    for f in files:
        if f.suffix == ".jsonl":
            for i, rec in enumerate(load_jsonl(f), 1):
                out.append((f"{f.name}:{rec.get('id', i)}", str(rec.get("text", ""))))
        else:
            paras = re.split(r"\n\s*\n", f.read_text(encoding="utf-8", errors="replace"))
            out.extend((f"{f.name}#p{i}", t) for i, t in enumerate(paras, 1) if t.strip())
    return out


def check(eval_rows: list[dict], index: CorpusIndex) -> list[ItemResult]:
    """Check every eval item (``id``, ``text``, optional ``correct``)."""
    for i, r in enumerate(eval_rows, 1):
        if not isinstance(r, dict) or "text" not in r:
            raise ValueError(f"eval item {i} has no 'text' field")
    return [index.check(str(r.get("id", i)), str(r["text"]), r.get("correct"))
            for i, r in enumerate(eval_rows, 1)]


def summary(results: list[ItemResult], max_rate: float = MAX_RATE) -> dict:
    """Counts, flagged rate, score on all vs clean items, verdict."""
    total = len(results)
    counts = {lab: sum(r.label == lab for r in results) for lab in ("CONTAMINATED", "PARTIAL", "CLEAN")}
    flagged = counts["CONTAMINATED"] + counts["PARTIAL"]
    rate = flagged / total if total else 0.0
    out: dict = {"items": total, **{k.lower(): v for k, v in counts.items()},
                 "rate": round(rate, 4), "max_rate": max_rate,
                 "verdict": "FAIL" if rate > max_rate else "PASS"}
    scored = [r for r in results if isinstance(r.correct, bool)]
    clean = [r for r in scored if r.label == "CLEAN"]
    if scored:
        out["score_all"] = round(sum(r.correct for r in scored) / len(scored), 4)
        out["scored_all"] = len(scored)
    if clean:
        out["score_clean"] = round(sum(r.correct for r in clean) / len(clean), 4)
        out["scored_clean"] = len(clean)
    return out


def render(results: list[ItemResult], s: dict, index: CorpusIndex, eval_name: str) -> str:
    lines = [f"Indexed {len(index.passages)} corpus passages, {len(index.grams):,} unique "
             f"{index.n}-grams (MinHash {PERMS} perms, {SHINGLE}-word shingles)",
             f"Checked {s['items']} eval items from {eval_name}"]
    for r in results:
        line = (f"{r.label:<12} {r.id:<4} overlap {r.overlap:4.0%}  run {r.longest_run:>2} words  "
                f"J~{r.jaccard:.2f}")
        lines.append(line + (f"  <- {r.source}" if r.source else ""))
    lines.append(f"Contamination: {s['contaminated']} contaminated + {s['partial']} partial = "
                 f"{s['contaminated'] + s['partial']}/{s['items']} items ({s['rate']:.0%}), "
                 f"limit {s['max_rate']:.0%}")
    if "score_all" in s and "score_clean" in s:
        delta = int(f"{s['score_clean'] * 100:.0f}") - int(f"{s['score_all'] * 100:.0f}")
        lines.append(f"Score: {s['score_all']:.0%} on all {s['scored_all']} items -> "
                     f"{s['score_clean']:.0%} on the {s['scored_clean']} clean items ({delta:+d} pts)")
    lines.append(f"Verdict: {s['verdict']} (exit {1 if s['verdict'] == 'FAIL' else 0})")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Check an eval set for leakage into a training corpus.")
    ap.add_argument("eval", type=Path, help="JSONL of {id, text, correct?} eval items")
    ap.add_argument("corpus", type=Path, help="corpus folder, .txt or .jsonl file")
    ap.add_argument("-n", "--ngram", type=int, default=NGRAM, help="word n-gram size (default 13)")
    ap.add_argument("--max-rate", type=float, default=MAX_RATE,
                    help="fail when the flagged share exceeds this (default 0.10)")
    ap.add_argument("--json", action="store_true", help="print a JSON report")
    args = ap.parse_args(argv)
    for p in (args.eval, args.corpus):
        if not p.exists():
            print(f"error: {p} not found", file=sys.stderr)
            return 2
    try:
        rows = load_jsonl(args.eval)
        index = CorpusIndex(load_corpus(args.corpus), max(1, args.ngram))
        results = check(rows, index)
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    s = summary(results, args.max_rate)
    if args.json:
        print(json.dumps({"summary": s, "results": [asdict(r) for r in results]}, indent=2))
    else:
        print(render(results, s, index, args.eval.name))
    return 1 if s["verdict"] == "FAIL" else 0


if __name__ == "__main__":
    sys.exit(main())
