"""Text Watermark Detector: embed and detect a keyed statistical watermark in text.

The scheme follows the "green list" idea used for LLM output watermarking, applied
at the word level with a synonym thesaurus so it works on any English text:

* For every word that belongs to a synonym group, a secret key and the previous
  word decide (via HMAC-SHA256) whether that word is "green" or "red".
  A fraction GAMMA of all choices is green.
* ``embed`` rewrites such words to a green synonym whenever one exists.
* ``detect`` counts green words.  Ordinary text is green about GAMMA of the time,
  so the count follows a binomial distribution; a one-proportion z-test tells
  whether the text was written with the key.

Without the key the green/red split looks random, so the mark cannot be seen or
reliably removed by flipping a few words.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import math
import random
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

GAMMA = 0.5
Z_WATERMARKED = 4.0
Z_SUSPECT = 2.0
MIN_SCORED = 10

SYNONYM_GROUPS: tuple[tuple[str, ...], ...] = (
    ("big", "large", "huge", "major"),
    ("small", "little", "tiny", "minor"),
    ("fast", "quick", "rapid", "swift"),
    ("show", "display", "reveal", "present"),
    ("use", "employ", "apply", "leverage"),
    ("help", "assist", "aid", "support"),
    ("start", "begin", "launch", "initiate"),
    ("end", "finish", "complete", "conclude"),
    ("important", "crucial", "vital", "essential"),
    ("simple", "easy", "basic", "straightforward"),
    ("hard", "difficult", "tough", "challenging"),
    ("often", "frequently", "regularly", "commonly"),
    ("check", "verify", "inspect", "examine"),
    ("find", "detect", "spot", "identify"),
    ("make", "create", "build", "produce"),
    ("get", "obtain", "acquire", "receive"),
    ("change", "modify", "alter", "adjust"),
    ("problem", "issue", "flaw", "weakness"),
    ("risk", "threat", "danger", "hazard"),
    ("goal", "aim", "objective", "target"),
    ("method", "approach", "technique", "strategy"),
    ("clear", "obvious", "evident", "plain"),
    ("strong", "robust", "solid", "sturdy"),
    ("weak", "fragile", "brittle", "flimsy"),
    ("new", "fresh", "novel", "recent"),
    ("many", "numerous", "several", "multiple"),
    ("also", "additionally", "furthermore", "moreover"),
    ("however", "nevertheless", "nonetheless", "still"),
    ("main", "primary", "principal", "chief"),
    ("whole", "entire", "complete_", "full"),
    ("correct", "accurate", "right", "exact"),
    ("show_", "demonstrate", "prove", "illustrate"),
    ("protect", "guard", "secure", "shield"),
    ("attack", "assault", "strike", "raid"),
    ("data", "information", "records", "facts"),
    ("tool", "utility", "instrument", "program"),
    ("quickly", "rapidly", "swiftly", "promptly"),
    ("carefully", "cautiously", "thoroughly", "closely"),
    ("idea", "concept", "notion", "thought"),
    ("result", "outcome", "finding", "consequence"),
    ("allow", "permit", "enable", "let"),
    ("need", "require", "demand", "want"),
    ("keep", "retain", "maintain", "preserve"),
    ("say", "state", "claim", "assert"),
    ("think", "believe", "suppose", "reckon"),
    ("try", "attempt", "seek", "endeavor"),
    ("good", "fine", "great", "excellent"),
    ("bad", "poor", "awful", "terrible"),
    ("usually", "typically", "normally", "generally"),
    ("maybe", "perhaps", "possibly", "potentially"),
)
# Entries with a trailing underscore are placeholders that keep each word in one group.
_WORD_TO_GROUP: dict[str, int] = {
    w: i for i, g in enumerate(SYNONYM_GROUPS) for w in g if not w.endswith("_")
}
_TOKEN_RE = re.compile(r"[A-Za-z]+|[^A-Za-z]+")


def candidates(word: str) -> tuple[str, ...]:
    """Real synonyms (including ``word``) of a lower-case word, or () if none."""
    group = _WORD_TO_GROUP.get(word)
    if group is None:
        return ()
    return tuple(w for w in SYNONYM_GROUPS[group] if not w.endswith("_"))


def is_green(key: bytes, prev: str, word: str, gamma: float = GAMMA) -> bool:
    """Keyed pseudo-random test: is ``word`` green after ``prev``?"""
    msg = f"{prev.lower()}\x1f{word.lower()}".encode()
    value = int.from_bytes(hmac.new(key, msg, hashlib.sha256).digest()[:8], "big")
    return value / 2**64 < gamma


def _match_case(template: str, word: str) -> str:
    if template.isupper() and len(template) > 1:
        return word.upper()
    if template[:1].isupper():
        return word.capitalize()
    return word


def tokenize(text: str) -> list[str]:
    return _TOKEN_RE.findall(text)


@dataclass
class EmbedResult:
    text: str
    eligible: int = 0
    replaced: int = 0
    already_green: int = 0
    no_green_option: int = 0


def embed(text: str, key: bytes, gamma: float = GAMMA) -> EmbedResult:
    """Rewrite synonym-group words to green choices, left to right."""
    out: list[str] = []
    res = EmbedResult(text="")
    prev = ""
    for tok in tokenize(text):
        if not tok[0].isalpha():
            out.append(tok)
            continue
        low = tok.lower()
        options = candidates(low)
        if options:
            res.eligible += 1
            if is_green(key, prev, low, gamma):
                res.already_green += 1
            else:
                green = [w for w in options if is_green(key, prev, w, gamma)]
                if green:
                    low = green[0]
                    tok = _match_case(tok, low)
                    res.replaced += 1
                else:
                    res.no_green_option += 1
        out.append(tok)
        prev = low
    res.text = "".join(out)
    return res


@dataclass
class Detection:
    scored: int
    green: int
    duplicates_skipped: int
    z: float
    p_value: float
    verdict: str
    marks: list[tuple[str, bool]] = field(default_factory=list)

    @property
    def green_rate(self) -> float:
        return self.green / self.scored if self.scored else 0.0


def z_score(green: int, scored: int, gamma: float = GAMMA) -> float:
    if scored == 0:
        return 0.0
    return (green - gamma * scored) / math.sqrt(scored * gamma * (1 - gamma))


def detect(text: str, key: bytes, gamma: float = GAMMA) -> Detection:
    """Count green words (each (prev, word) pair once) and run a z-test."""
    seen: set[tuple[str, str]] = set()
    marks: list[tuple[str, bool]] = []
    green = dups = 0
    prev = ""
    for tok in tokenize(text):
        if not tok[0].isalpha():
            continue
        low = tok.lower()
        if candidates(low):
            if (prev, low) in seen:
                dups += 1
            else:
                seen.add((prev, low))
                hit = is_green(key, prev, low, gamma)
                green += hit
                marks.append((tok, hit))
        prev = low
    scored = len(marks)
    z = z_score(green, scored, gamma)
    p = 0.5 * math.erfc(z / math.sqrt(2))
    if scored < MIN_SCORED:
        verdict = "TOO SHORT"
    elif z >= Z_WATERMARKED:
        verdict = "WATERMARKED"
    elif z >= Z_SUSPECT:
        verdict = "SUSPECT"
    else:
        verdict = "NOT DETECTED"
    return Detection(scored, green, dups, z, p, verdict, marks)


def paraphrase(text: str, rate: float, seed: int = 0) -> tuple[str, int]:
    """Simulate a keyless paraphraser: swap a fraction of synonym words at random."""
    rng = random.Random(seed)
    out: list[str] = []
    swapped = 0
    for tok in tokenize(text):
        options = candidates(tok.lower()) if tok[0].isalpha() else ()
        if options and rng.random() < rate:
            others = [w for w in options if w != tok.lower()]
            tok = _match_case(tok, rng.choice(others))
            swapped += 1
        out.append(tok)
    return "".join(out), swapped


def format_detection(d: Detection, label: str) -> str:
    return (
        f"{label}: {d.green}/{d.scored} green ({d.green_rate:.0%})  "
        f"z = {d.z:+.2f}  p = {d.p_value:.1e}  -> {d.verdict}"
    )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("embed", "detect", "attack"):
        p = sub.add_parser(name)
        p.add_argument("file", type=Path)
        p.add_argument("--key", required=True, help="shared secret watermark key")
        if name == "embed":
            p.add_argument("-o", "--output", type=Path)
        if name == "detect":
            p.add_argument("--json", action="store_true")
        if name == "attack":
            p.add_argument("--rates", default="0,0.25,0.5,0.75,1.0")
            p.add_argument("--seed", type=int, default=0)
    args = ap.parse_args(argv)

    try:
        text = args.file.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3
    key = args.key.encode()

    if args.cmd == "embed":
        res = embed(text, key)
        if args.output:
            args.output.write_text(res.text, encoding="utf-8")
        else:
            sys.stdout.write(res.text)
        print(
            f"eligible words: {res.eligible}  replaced: {res.replaced}  "
            f"already green: {res.already_green}  no green synonym: {res.no_green_option}",
            file=sys.stderr,
        )
        return 0

    if args.cmd == "attack":
        print(f"Paraphrase attack on {args.file.name} (seed {args.seed})")
        for rate in (float(r) for r in args.rates.split(",")):
            attacked, n = paraphrase(text, rate, args.seed)
            print(format_detection(detect(attacked, key), f"swap {rate:>4.0%} ({n:>2} words)"))
        return 0

    d = detect(text, key)
    if args.json:
        print(json.dumps({
            "scored": d.scored, "green": d.green, "green_rate": round(d.green_rate, 4),
            "duplicates_skipped": d.duplicates_skipped, "z": round(d.z, 3),
            "p_value": d.p_value, "verdict": d.verdict,
        }, indent=2))
    else:
        print(" ".join(f"[{w}]" if g else w for w, g in d.marks))
        print(format_detection(d, args.file.name))
    return {"WATERMARKED": 2, "SUSPECT": 1}.get(d.verdict, 0)


if __name__ == "__main__":
    raise SystemExit(main())
