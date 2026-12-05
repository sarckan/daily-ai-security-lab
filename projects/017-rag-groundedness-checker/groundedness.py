"""RAG Groundedness Checker.

Checks an LLM answer against the context it was given (the retrieved passages
in a RAG pipeline) and flags every sentence that the context does not back up.

For each answer sentence the checker:

1. finds the best-matching context sentence using content-word recall
   (with light stemming) blended with bigram recall,
   (context sentences are also split into clauses, so evidence is specific),
2. runs three consistency checks against that evidence:
   NUMBER_MISMATCH  - a number in the claim appears nowhere in the context,
   NEGATION_FLIP    - the claim negates the evidence (or the other way round),
   UNKNOWN_ENTITY   - a capitalised name in the claim appears nowhere in the context,
3. assigns a verdict: SUPPORTED, PARTIAL, UNSUPPORTED or CONTRADICTED.

The overall groundedness score is 0-100. Standard library only.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

STOPWORDS = frozenset(
    """a an the and or but if then than of to in on at by for with from as is are was
    were be been being it its this that these those there their they them he she his
    her we our you your i me my which who whom what when where why how all any each
    can could should would will shall may might must do does did has have had into
    over under about also so such only very more most other some""".split()
)
NEGATIONS = frozenset({"not", "no", "never", "none", "cannot", "without", "nor", "neither"})
SUPPORTED_AT = 0.60
PARTIAL_AT = 0.35
WEIGHTS = {"SUPPORTED": 1.0, "PARTIAL": 0.5, "UNSUPPORTED": 0.0, "CONTRADICTED": 0.0}

_SENT_RE = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9\"'(])")
_WORD_RE = re.compile(r"[A-Za-z][A-Za-z'-]*|\d+(?:[.,]\d+)*%?")
_NUM_RE = re.compile(r"\d+(?:[.,]\d+)*")
_ENTITY_RE = re.compile(r"\b[A-Z][a-zA-Z0-9]+(?:\s+[A-Z][a-zA-Z0-9]+)*")


@dataclass
class SentenceResult:
    """Verdict for one answer sentence."""

    index: int
    sentence: str
    verdict: str
    support: float
    evidence: str
    flags: list[str] = field(default_factory=list)


@dataclass
class Report:
    """Groundedness report for a whole answer."""

    score: int
    sentences: list[SentenceResult]

    @property
    def counts(self) -> dict[str, int]:
        out = {v: 0 for v in WEIGHTS}
        for s in self.sentences:
            out[s.verdict] += 1
        return out


def split_sentences(text: str) -> list[str]:
    """Split text into sentences on terminal punctuation."""
    text = re.sub(r"\s+", " ", text).strip()
    return [s.strip() for s in _SENT_RE.split(text) if s.strip()] if text else []


def evidence_units(context: str) -> list[str]:
    """Context sentences plus their clauses (split on ';' and ' and '),
    so one claim is not judged against an unrelated half of a sentence."""
    units: list[str] = []
    for sent in split_sentences(context):
        units.append(sent)
        parts = [p.strip(" .") for p in re.split(r";\s+|,?\s+and\s+", sent)]
        if len(parts) > 1 and all(len(p.split()) >= 3 for p in parts):
            units.extend(parts)
    return units


def stem(word: str) -> str:
    """Very small suffix stripper so 'rotated' and 'rotation' meet at 'rotat'."""
    w = word.lower().replace("'", "")
    for suffix in ("ations", "ation", "ings", "ing", "ies", "ied", "ed", "es", "ly", "s", "e"):
        if w.endswith(suffix) and len(w) - len(suffix) >= 3:
            return w[: -len(suffix)]
    return w


def content_tokens(text: str) -> list[str]:
    """Lower-cased, stemmed tokens with stopwords and negations removed."""
    toks = [t.lower() for t in _WORD_RE.findall(text)]
    return [stem(t) for t in toks if t not in STOPWORDS and t not in NEGATIONS]


def numbers(text: str) -> set[str]:
    """Normalised numbers in the text ('1,000' -> '1000')."""
    return {n.replace(",", "") for n in _NUM_RE.findall(text)}


def has_negation(text: str) -> bool:
    words = {w.lower() for w in _WORD_RE.findall(text)}
    return bool(words & NEGATIONS) or "n't" in text.lower()


def entities(text: str) -> set[str]:
    """Capitalised names, ignoring the sentence-initial word."""
    found: set[str] = set()
    for m in _ENTITY_RE.finditer(text):
        name = m.group(0)
        if m.start() == 0:  # drop the first word: it is capitalised anyway
            parts = name.split()[1:]
            if not parts:
                continue
            name = " ".join(parts)
        if name.lower() not in STOPWORDS:
            found.add(name)
    return found


def support_score(claim: str, evidence: str) -> float:
    """0..1: how much of the claim's content the evidence covers."""
    c, e = content_tokens(claim), content_tokens(evidence)
    if not c:
        return 1.0
    e_set = set(e)
    unigram = sum(t in e_set for t in c) / len(c)
    c_bi = list(zip(c, c[1:]))
    if not c_bi:
        return unigram
    e_bi = set(zip(e, e[1:]))
    bigram = sum(b in e_bi for b in c_bi) / len(c_bi)
    return round(0.7 * unigram + 0.3 * bigram, 3)


def check_sentence(index: int, claim: str, context_sents: list[str], context: str) -> SentenceResult:
    """Score one answer sentence against all context sentences."""
    best, best_score = "", 0.0
    for ev in context_sents:
        s = support_score(claim, ev)
        # prefer the higher score; on a tie prefer the shorter, more specific unit
        if s > best_score or (s == best_score and best and len(ev) < len(best)):
            best, best_score = ev, s

    flags: list[str] = []
    ctx_numbers = numbers(context)
    missing = sorted(numbers(claim) - ctx_numbers)
    if missing:
        flags.append(f"NUMBER_MISMATCH: {', '.join(missing)} not in context")
    if best and best_score >= PARTIAL_AT and has_negation(claim) != has_negation(best):
        flags.append("NEGATION_FLIP: claim and evidence disagree on negation")
    ctx_lower = context.lower()
    unknown = sorted(e for e in entities(claim) if e.lower() not in ctx_lower)
    if unknown:
        flags.append(f"UNKNOWN_ENTITY: {', '.join(unknown)}")

    hard = any(f.startswith(("NUMBER_MISMATCH", "NEGATION_FLIP")) for f in flags)
    if hard and best_score >= PARTIAL_AT:
        verdict = "CONTRADICTED"
    elif best_score >= SUPPORTED_AT and not flags:
        verdict = "SUPPORTED"
    elif best_score >= PARTIAL_AT:
        verdict = "PARTIAL"
    else:
        verdict = "UNSUPPORTED"
    return SentenceResult(index, claim, verdict, round(best_score, 2), best, flags)


def check(answer: str, context: str) -> Report:
    """Check every sentence of ``answer`` against ``context``."""
    ctx_sents = evidence_units(context)
    results = [check_sentence(i + 1, s, ctx_sents, context) for i, s in enumerate(split_sentences(answer))]
    if not results:
        return Report(100, [])
    score = round(100 * sum(WEIGHTS[r.verdict] for r in results) / len(results))
    return Report(score, results)


DEMO_CONTEXT = """Acme VPN rotates its session keys every 60 minutes.
Keys are derived with HKDF-SHA256 from an X25519 key exchange.
The client supports TLS 1.3 only. Logs are kept for 7 days and do not include user IP addresses.
Multi-factor authentication is required for all administrator accounts."""

DEMO_ANSWER = """Acme VPN rotates session keys every 60 minutes.
Keys are derived with HKDF-SHA256 from an X25519 key exchange.
Logs are kept for 30 days.
Admin accounts need multi-factor authentication.
Logs include user IP addresses.
The service was audited by Deloitte in 2025."""


def render(report: Report) -> str:
    """Human-readable report."""
    icon = {"SUPPORTED": "OK ", "PARTIAL": "~  ", "UNSUPPORTED": "?? ", "CONTRADICTED": "XX "}
    lines = []
    for r in report.sentences:
        lines.append(f"[{r.index}] {icon[r.verdict]}{r.verdict:<12} support={r.support:.2f}  {r.sentence}")
        for f in r.flags:
            lines.append(f"      - {f}")
    c = report.counts
    lines.append(
        f"Groundedness: {report.score}/100  "
        f"({c['SUPPORTED']} supported, {c['PARTIAL']} partial, "
        f"{c['UNSUPPORTED']} unsupported, {c['CONTRADICTED']} contradicted)"
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Flag answer sentences not grounded in the given context.")
    p.add_argument("--context", type=Path, help="file with the retrieved context")
    p.add_argument("--answer", type=Path, help="file with the model's answer")
    p.add_argument("--demo", action="store_true", help="run the built-in example")
    p.add_argument("--json", action="store_true", help="print JSON instead of text")
    p.add_argument("--threshold", type=int, default=70, help="minimum passing score (default 70)")
    args = p.parse_args(argv)

    if args.demo:
        context, answer = DEMO_CONTEXT, DEMO_ANSWER
    elif args.context and args.answer:
        try:
            context = args.context.read_text(encoding="utf-8")
            answer = args.answer.read_text(encoding="utf-8")
        except FileNotFoundError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    else:
        p.error("use --demo or give both --context and --answer")

    report = check(answer, context)
    if args.json:
        print(json.dumps({"score": report.score, "counts": report.counts,
                          "sentences": [asdict(s) for s in report.sentences]}, indent=2))
    else:
        print(render(report))
    failed = report.score < args.threshold or report.counts["CONTRADICTED"] > 0
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
