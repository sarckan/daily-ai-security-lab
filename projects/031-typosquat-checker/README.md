# 031 · Dependency Typosquat Checker

▶ **Watch the 30-second demo:** [demo.mp4](demo.mp4)

**Category:** Python Tooling · **Language:** Python 3.11+ · **Dependencies:** none (standard library)

Checks the package names in a `requirements.txt` or `pyproject.toml` **before** `pip install` runs. Every name is compared with a built-in list of 186 popular PyPI packages; a name that is not popular itself but sits suspiciously close to one is flagged:

| Rule | Severity | What it catches | Example |
|---|---|---|---|
| `T1` | HIGH | same letters, different separators | `scikitlearn` → `scikit-learn` |
| `T2` | HIGH | one edit away: missing, extra, wrong or swapped letter | `reqeusts` → `requests` |
| `T3` | MEDIUM | two edits away (only for targets of 8+ characters) | `tensrflw` → `tensorflow` |
| `T4` | HIGH | lookalike characters (`0/o`, `1/l`, `i/l`, `rn/m`, `vv/w`, `3/e`, `4/a`, `5/s`, `7/t`) | `djang0` → `django` |
| `T5` | MEDIUM | popular name plus a prefix (`python-`, `py-`, `pip-`, …) or suffix (`-python`, `-dev`, `-sdk`, `2`, …) | `pandas-python` → `pandas` |
| `T6` | HIGH | non-ASCII characters, e.g. a Cyrillic `у` that renders like `y` | `numpу` → `numpy` |

## Why it matters

Typosquatting is one of the most common ways malicious packages reach developer machines and CI runners: an attacker publishes `reqeusts` or `python-black`, and one slip of the keyboard, a copy-paste from a bad tutorial or a suggestion you accept without reading runs their `setup.py` with your credentials. A check that only looks at the names costs nothing, needs no network access and can run in a pre-commit hook or as the first CI step.

## How it works

1. **Parse.** `requirements.txt` lines are read up to the first version, extra, marker or comment; `-r`, `-e` and URL lines are skipped. For `pyproject.toml`, `[project] dependencies` and every `optional-dependencies` group are read with `tomllib`.
2. **Normalise.** Names are lower-cased and runs of `-`, `_`, `.` become `-` (PEP 503), so `Scikit_Learn` and `scikit-learn` are the same package. Popular names are never flagged.
3. **Match.** Rules run from the most specific to the weakest: `T6` non-ASCII (mapped back to ASCII to name the target), `T1` separators removed, `T4` lookalike skeleton, `T2` one edit (optimal string alignment distance, so a swap counts as one edit; names and targets of 4+ characters), `T5` prefix/suffix, `T3` two edits. The first rule that fires is reported with the package it imitates.
4. **Score.** HIGH = 25, MEDIUM = 10 points, capped at 100. Verdict `LIKELY TYPOSQUAT` if any HIGH, `SUSPICIOUS` if only MEDIUM, otherwise `CLEAN`.
5. **Exit code.** 1 if any finding is at least `--fail-on` (default HIGH), 2 for unreadable input or no dependencies, otherwise 0.

## How to run

```bash
cd projects/031-typosquat-checker
python typosquat_checker.py examples/requirements.txt
python typosquat_checker.py examples/pyproject.toml --json
python typosquat_checker.py requirements.txt --allow my-internal-lib --fail-on MEDIUM
python -m pytest -q
```

Options: `--allow NAME` (repeatable) trusts a name, `--popular FILE` adds your own popular or internal package names (one per line), `--fail-on HIGH|MEDIUM`, `--json`.

## Example output

`python typosquat_checker.py examples/requirements.txt`:

```text
Checked 13 dependencies against 186 popular packages

HIGH   T2  reqeusts       line 3   looks like 'requests': one edit away (swapped letters)
HIGH   T4  djang0         line 6   looks like 'django': lookalike characters
HIGH   T1  scikitlearn    line 7   looks like 'scikit-learn': same letters, different separators
MEDIUM T5  pandas-python  line 10  looks like 'pandas': suffix '-python' added
HIGH   T2  torchh         line 11  looks like 'torch': one edit away (extra letter)
HIGH   T6  numpу          line 12  looks like 'numpy': non-ASCII characters ['у']

OK (7): flask, numpy, pandas, colorama, urllib3, python-dateutil, requests-toolbelt
Risk score: 100/100  verdict: LIKELY TYPOSQUAT (5 HIGH, 1 MEDIUM)
```

Exit code: `1`. The clean file `examples/clean_requirements.txt` gives `CLEAN` and exit code `0`.

## Limitations & ideas

- The popular list is a hand-picked snapshot of widely used packages. Names close to a package that is not on it are not checked; add your own with `--popular`.
- A legitimate package can sit one edit away from a popular one (`pyaml` vs `pyyaml`). Review the finding, then `--allow` it.
- Only names are checked. A correctly spelled but compromised package, or a dependency confusion attack on an internal name, needs other controls (hash pinning, a private index with priority).
- Ideas: read `poetry.lock` / `uv.lock`, keyboard-adjacency weighting for substitutions, and a refreshed popular list from download statistics.
