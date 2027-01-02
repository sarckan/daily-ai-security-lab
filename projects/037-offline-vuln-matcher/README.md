# 037 · Offline Vulnerability Matcher

▶ **Watch the 30-second demo:** [demo.mp4](demo.mp4)

**Category:** Python Tooling · **Language:** Python 3.11+ · **Dependencies:** none (standard library)

`vuln_matcher.py` checks the pinned packages in a `requirements.txt` against a **local** file of security advisories in the [OSV format](https://ossf.github.io/osv-schema/) and tells you which pins are vulnerable, how bad it is and which version fixes it. No network, no account, no `pip install`: it works in an air-gapped build agent or on a laptop on a plane.

## Why it matters

"Is `3.0.0rc1` affected by a bug fixed in `3.0.0`?" sounds trivial until you compare the strings. As text, `"3.0.0rc1" > "3.0.0"`, `"1.10" < "1.9"` and `"1.0" != "1.0.0"`. Home-grown checks that split on dots or compare strings quietly mark vulnerable versions as safe. Advisory ranges have their own traps too: `fixed` is exclusive, `last_affected` is inclusive, and one advisory can have several affected intervals (`1.0 – 1.9.1` and `2.0 – 2.0.3`). This tool gets both halves right, with nothing but the standard library.

## How it works

1. **Parse the lock file.** Every `name==version` line becomes a pin; names are normalised the PEP 503 way (`Acme_YAML` → `acme-yaml`), extras, markers and comments are stripped. Anything looser (`>=`, `~=`, `==1.*`) is reported as **UNPINNED** because it cannot be checked.
2. **Order versions like pip.** A PEP 440 parser turns each version into a sort key: epoch, release with trailing zeros dropped, then `dev < a < b < rc < final < post`. So `1.0.dev1 < 1.0a1 < 1.0rc1 < 1.0 == 1.0.0 < 1.0.post1 < 1.0.1`. Checked against the `packaging` library on 79,800 random version pairs: 0 mismatches.
3. **Walk the OSV ranges.** For each advisory of a pinned package (PyPI entries only), the `ECOSYSTEM` range events are sorted and walked: `introduced` opens an affected interval, `fixed` closes it before that version, `last_affected` closes it after. Explicit `versions` lists are matched too.
4. **Report.** Each hit gets the advisory id, severity (`database_specific.severity`: LOW / MODERATE / HIGH / CRITICAL) and the smallest fixing version, or `no fix`. Risk score 0-100: LOW 3, MODERATE 10, HIGH 20, CRITICAL 40 per finding, +5 per unpinned line, capped at 100.

## How to run

```bash
cd projects/037-offline-vuln-matcher
python vuln_matcher.py check examples/requirements.txt examples/advisories.json
python -m pytest -q
```

Options: `--fail-on HIGH` (lowest severity that fails the build, default `LOW`), `--json` for machine-readable output.
`python vuln_matcher.py compare 3.0.0rc1 3.0.0` compares two versions and prints `<`, `=` or `>`.
Exit codes for `check`: `1` a finding at or above `--fail-on`, `0` otherwise, `2` unreadable file or invalid version.

For real data, export advisories from [osv.dev](https://osv.dev) (it publishes a zip of all PyPI advisories as OSV JSON files) and combine the records you need into one JSON list. The example database uses **fictional `acme-*` packages** so it does not make claims about real ones.

## Example output

```text
package      version      advisory        severity  fixed in
acme-yaml    5.3          DLAB-2027-0002  CRITICAL  5.4
acme-auth    1.9.0.post1  DLAB-2027-0005  HIGH      1.9.1
acme-crypto  3.0.0rc1     DLAB-2027-0003  MODERATE  3.0.0
acme-parser  0.9.2        DLAB-2027-0006  MODERATE  no fix
acme-http    2.4.1        DLAB-2027-0001  LOW       2.5.0
acme-log     ?            UNPINNED        -         line 9: acme-log>=1.2
7 pinned, 5 vulnerable, 5 advisories, 1 unpinned -> risk 88/100
```

What each row shows: `Acme_YAML==5.3` matched after name normalisation; `1.9.0.post1` is inside the first of two affected intervals; the release candidate `3.0.0rc1` is *older* than the fix `3.0.0`; `acme-parser` is covered by an inclusive `last_affected` bound with no fix released. `acme-template==3.1.4` (fixed in 3.1.3) and `acme-cache==4.0.0` (affected only in 2.0 – 3.2.0; the npm entry of the same advisory is ignored) are correctly left out.

## Limitations & ideas

- Only exact pins are checked. Resolve ranges first (`pip-compile`, `pip freeze`) and feed the resulting lock file.
- Transitive dependencies are only covered if they are in the file, so use a full lock file rather than the top-level list.
- `SEMVER` and `GIT` range types are skipped; PyPI advisories use `ECOSYSTEM`. Local version labels (`+cpu`) are ignored for ordering.
- Severity comes from `database_specific.severity`; advisories without it count as MODERATE. Parsing CVSS vectors would give a finer score.
- Ideas: read `pyproject.toml` / `poetry.lock`, an `--ignore ID` allow-list with expiry dates, a SARIF output for code-scanning dashboards, and a `--upgrade-plan` that picks the smallest version fixing every advisory at once.
