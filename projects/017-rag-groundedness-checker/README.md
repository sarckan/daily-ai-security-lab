# 017 · RAG Groundedness Checker

▶ **Watch the 30-second demo:** [demo.mp4](demo.mp4)

**Category:** AI/ML · **Language:** Python 3.11+ · **Dependencies:** none (standard library)

Checks an LLM answer against the context it was given (the retrieved passages in a RAG pipeline) and flags every sentence the context does not back up. Each sentence gets a verdict, a support score, the evidence it was matched to and the reason it failed, plus a 0-100 groundedness score for the whole answer.

## Why it matters

A RAG system is only as trustworthy as its weakest sentence. The model reads "logs are kept for 7 days and do not include user IP addresses" and confidently writes "logs are kept for 30 days" or "logs include user IP addresses". Both sound right, share most of their words with the source, and slip past a quick read. In security docs, compliance answers or support bots, that is a wrong statement with your name on it. A cheap, explainable check before the answer is shown catches the most common failure modes: changed numbers, flipped negations and invented names.

## How it works

1. **Split.** The answer is split into sentences. The context is split into sentences *and* clauses (on `;` and ` and `), so a claim is compared with the specific part of a sentence that talks about it.
2. **Find the evidence.** For every answer sentence, each context unit gets a support score: `0.7 × content-word recall + 0.3 × bigram recall`, after removing stopwords and light stemming (`rotates`/`rotate` → `rotat`). The best unit is the evidence; on a tie the shorter, more specific one wins.
3. **Check consistency.**
   - `NUMBER_MISMATCH`: a number in the claim (`1,000` = `1000`) appears nowhere in the context.
   - `NEGATION_FLIP`: the claim and its evidence disagree on `not / no / never / without / n't`.
   - `UNKNOWN_ENTITY`: a capitalised name in the claim appears nowhere in the context.
4. **Verdict.**
   - `CONTRADICTED`: support ≥ 0.35 **and** a number mismatch or negation flip (it talks about the same thing but says something different).
   - `SUPPORTED`: support ≥ 0.60 and no flags.
   - `PARTIAL`: support ≥ 0.35 (a loose paraphrase, worth a second look).
   - `UNSUPPORTED`: support < 0.35 (the context never says this).
5. **Score.** `groundedness = 100 × mean(SUPPORTED 1, PARTIAL 0.5, others 0)`.

Exit codes: `0` pass, `1` score below `--threshold` (default 70) or any sentence CONTRADICTED, `2` file not found. Drop it into a CI eval or a pre-display guardrail.

## How to run

```bash
cd projects/017-rag-groundedness-checker
python groundedness.py --demo
python groundedness.py --context examples/context.txt --answer examples/answer.txt --json
python -m pytest -q
```

## Example output

`python groundedness.py --demo` (the files in `examples/`):

```text
[1] OK SUPPORTED    support=1.00  Acme VPN rotates session keys every 60 minutes.
[2] OK SUPPORTED    support=1.00  Keys are derived with HKDF-SHA256 from an X25519 key exchange.
[3] XX CONTRADICTED support=0.62  Logs are kept for 30 days.
      - NUMBER_MISMATCH: 30 not in context
[4] ~  PARTIAL      support=0.49  Admin accounts need multi-factor authentication.
[5] XX CONTRADICTED support=0.93  Logs include user IP addresses.
      - NEGATION_FLIP: claim and evidence disagree on negation
[6] ?? UNSUPPORTED  support=0.00  The service was audited by Deloitte in 2025.
      - NUMBER_MISMATCH: 2025 not in context
      - UNKNOWN_ENTITY: Deloitte
Groundedness: 42/100  (2 supported, 1 partial, 1 unsupported, 2 contradicted)
```

Sentence 3 matched the clause "Logs are kept for 7 days", sentence 5 matched the full sentence that says logs "do not include user IP addresses".

## Limitations & ideas

- Lexical, not semantic: a true paraphrase with different words ("admin" vs "administrator") lands as PARTIAL, and a contradiction phrased with antonyms ("disabled" vs "enabled") is missed. An embedding model or a small NLI model would fix both.
- Negation detection is word-based and sentence-level; double negatives and scope ("not only") can confuse it.
- Units are not normalised (`60 minutes` vs `1 hour` is a number mismatch).
- Ideas: per-claim citations back to document IDs, an embedding-similarity backend, antonym lists for security terms (allow/deny, enabled/disabled), and a batch mode that reads JSONL eval sets.
