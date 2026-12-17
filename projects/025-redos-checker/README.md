# 025 · ReDoS Checker

▶ **Watch the 30-second demo:** [demo.mp4](demo.mp4)

**Category:** Python Tooling · **Language:** Python 3.11+ · **Dependencies:** none (standard library)

Finds regular expressions in Python code that can backtrack catastrophically (ReDoS, CWE-1333). Each `re.*` pattern is turned into an automaton and checked for ambiguity, so the tool does not guess from the look of a pattern: when it reports a problem, it prints the input that triggers it. The audited code is parsed, never imported or run.

## Why it matters

`^(\w+\s?)+$` looks like a harmless username check. Give it 26 letters and an exclamation mark and Python's `re` needs several seconds to say "no match"; each extra letter doubles the time. One form field or HTTP header is enough to pin a worker at 100% CPU, and `re` has no timeout. These patterns pass code review and unit tests because they are only slow on inputs that *almost* match.

## How it works

1. **Extract.** The file is parsed with `ast`. Every `re.compile/match/fullmatch/search/sub/subn/split/findall/finditer` call with a literal string pattern is collected, including import aliases and `re.I | re.X` style flags.
2. **Build the automaton.** The parse tree of the `re` module becomes a position automaton: one state per character matcher. Edges store *in how many ways* the engine can get from one state to the next. In `(\w+\s?)+` a letter can follow a letter by staying in the inner `+` or by starting a new round of the outer one: two ways.
3. **Search for ambiguity.**

   | Verdict | Meaning | Exit code |
   |---|---|---|
   | `EXPONENTIAL` | a loop can read the same text (the *pump*) along two different routes, so the work multiplies with every repeat | 2 |
   | `POLYNOMIAL` | two loops in a row can share the same text, e.g. `\s*(.*)\s*`, so the work grows as n², n³, ... | 1 |
   | `UNKNOWN` | the search budget ran out or the file could not be parsed | 1 |
   | `OK` | no ambiguous loop that can be forced to fail | 0 |

4. **Confirm the failure.** Backtracking only explodes when the match fails, so the tool tries a few endings on a short input with the real `re` engine. `(a+)+` with nothing after it always matches and is reported `OK`.
5. **Count.** `paths` is the exact number of ways the automaton can read the input after 10, 20 and 30 pumps.

A folder scan returns the worst verdict. Exit code `3` means a missing path or an invalid `--pattern`.

## How to run

```bash
cd projects/025-redos-checker
python redos_checker.py examples/validators.py
python redos_checker.py --pattern '^(\w++\s?)+$'
python redos_checker.py path/to/your/project --json
python -m pytest -q
```

## Example output

`python redos_checker.py examples/validators.py`:

```text
EXPONENTIAL  validators.py:5  ^(\w+\s?)+$
             input: 'a' + 'a'*n + '!'
             paths: n=10: 1,024  n=20: 1,048,576  n=30: 1,073,741,824
OK           validators.py:6  ^[a-z0-9]+(-[a-z0-9]+)*$
OK           validators.py:7  ^\d+(\.\d+){0,3}$
EXPONENTIAL  validators.py:8  ^([a-z0-9]+\.?)+[a-z]{2,}$
             input: 'a' + 'a'*n + '!'
             paths: n=10: 2,047  n=20: 2,097,151  n=30: 2,147,483,647
POLYNOMIAL   validators.py:12  ^(\w+):\s*(.*)\s*$
             input: 'a: ' + ' '*n + '\n!\n!'
             paths: n=10: 78  n=20: 253  n=30: 528
OK           validators.py:16  ^(\w+):\s*(\S+(?:\s+\S+)*)$
Checked 6 patterns: 2 exponential, 1 polynomial, 3 ok
```

## Fixing a finding

- Make neighbouring parts unable to match the same character, as `SLUG` in the example does with its `-` separator.
- On Python 3.11+, use a possessive quantifier or an atomic group: `^(\w++\s?)+$` is `OK`. These can change what a pattern matches, so run your tests afterwards.
- Limit the input length before matching.

## Limitations & ideas

- Anchors, lookarounds and backreferences are ignored when building the automaton. A lookahead that rules the pump out can cause a false alarm, and a bad loop *inside* a lookaround is missed.
- `x{m,n}` is unrolled to at most 12 copies, so patterns that are only slow because of large counters, like `(a?){25}a{25}`, are not flagged.
- `search()` also retries from every start position, which makes patterns such as `\s+$` quadratic. That cost is not counted.
- Character classes are compared on ASCII, a few Unicode samples and the boundaries used in the pattern, not on all of Unicode.
- `bytes` patterns and patterns built at runtime are skipped. The parser comes from `re._parser`, a private module that may change between Python versions.
- Ideas: suggest the rewrite automatically, SARIF output, a pre-commit hook, and checking `regex` library patterns.
