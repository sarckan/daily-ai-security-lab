# 034 · SBOM Drift Detector

▶ **Watch the 30-second demo:** [demo.mp4](demo.mp4)

**Category:** Python Tooling · **Language:** Python 3.11+ · **Dependencies:** none (standard library)

Compares the **CycloneDX JSON SBOM** of your last release with the one from a new build and tells you which dependency changes deserve a human look before you ship: an artifact whose hash changed while its version did not, a package that suddenly comes from a different index, a silent downgrade, a new GPL dependency, a component with no hash at all.

## Why it matters

Most supply-chain incidents do not add a scary new package; they change an existing one quietly. A dependency gets re-published under the same version, a lockfile regeneration pulls a package from an internal mirror instead of PyPI, a resolver conflict downgrades `urllib3` past a security fix, or a transitive dependency arrives with a license your company cannot ship. An SBOM is generated on every build anyway (`cyclonedx-py`, `syft`, `trivy`); diffing it against the previous release turns it from a compliance file into a release gate.

## How it works

1. **Load both SBOMs.** Every component is keyed by its package URL without the version (`pkg:pypi/pyyaml`), names normalised PEP 503-style so `PyYAML`, `pyyaml` and `py_yaml` match. Version, licenses, hashes and the purl `repository_url` qualifier are kept.
2. **Match components** into added, removed and changed.
3. **Run 10 rules** on every changed or new component:

| Rule | Severity | Fires when |
|---|---|---|
| `SAME_VERSION_NEW_HASH` | critical | same name and version, but a shared hash algorithm gives a different digest |
| `INDEX_CHANGED` | high | the package's `repository_url` (index / mirror) changed |
| `DOWNGRADE` | high | the version went backwards (numeric compare, so `1.10 > 1.9`) |
| `COPYLEFT_LICENSE` | high | a new component, or a license change, brings in GPL / AGPL / SSPL / OSL / EUPL |
| `LICENSE_CHANGED` | medium | any other license change |
| `NEW_COMPONENT` | medium | dependency that was not in the previous release |
| `MAJOR_BUMP` | low | the major version went up |
| `MISSING_HASH` | low | a new or changed component has no SHA-256 (or stronger) hash |
| `REMOVED_COMPONENT` | info | dependency dropped |
| `UPGRADE` | info | minor / patch upgrade |

4. **Score.** critical 40, high 20, medium 10, low 3, info 0, capped at 100. `0` → NO RISKY DRIFT, `1-39` → REVIEW, `40+` → BLOCK RELEASE.

## How to run

```bash
cd projects/034-sbom-drift-detector
python sbom_drift.py examples/before.json examples/after.json
python -m pytest -q
```

Options: `--json` for machine-readable output, `--fail-on {info,low,medium,high,critical}` (default `high`).
Exit codes: `0` nothing at or above `--fail-on`, `1` drift at or above `--fail-on`, `2` unreadable or non-CycloneDX input.

In CI, generate the SBOM for the build and compare it with the one stored for the last release:

```bash
cyclonedx-py environment -o after.json
python sbom_drift.py release-sbom.json after.json --fail-on high
```

## Example output

`examples/after.json` is the next build of a small Flask service: `certifi` was re-published with a new hash, `PyYAML` now comes from a mirror, `urllib3` was downgraded and an unhashed GPL package appeared.

```text
$ python sbom_drift.py examples/before.json examples/after.json
before: 8 components, after: 8 components
  CRITICAL SAME_VERSION_NEW_HASH certifi 2023.7.22: SHA-256 d05534877a1d... -> 5091a50d6165... (artifact re-published or tampered)
  HIGH     COPYLEFT_LICENSE      fastjsonx 0.9.1: license GPL-3.0-only
  HIGH     DOWNGRADE             urllib3: 2.0.7 -> 1.26.18
  HIGH     INDEX_CHANGED         PyYAML 6.0.1: source default index -> https://pypi.mirror.example/simple
  MEDIUM   NEW_COMPONENT         fastjsonx 0.9.1: new dependency, review before release
  LOW      MAJOR_BUMP            cryptography: 41.0.7 -> 42.0.5
  LOW      MAJOR_BUMP            flask: 2.3.3 -> 3.0.3
  LOW      MISSING_HASH          fastjsonx 0.9.1: no SHA-256 or stronger hash recorded
  INFO     REMOVED_COMPONENT     colorama 0.4.6: no longer in the SBOM
  INFO     UPGRADE               requests: 2.31.0 -> 2.32.3
-> risk 100/100 BLOCK RELEASE (1 critical, 3 high, 1 medium, 3 low, 2 info)
```

## Limitations & ideas

- **CycloneDX JSON only.** SPDX and CycloneDX XML are not parsed yet.
- **Loose version ordering.** Numbers compare numerically and pre-release tags sort below numbers; full PEP 440 / SemVer / Debian ordering is not implemented.
- **Hash comparison needs the same algorithm** on both sides; an SBOM that switches from SHA-256 to SHA-512 is not flagged as a hash change.
- It reports *what changed*, not *whether it is vulnerable*: pair it with a vulnerability scanner (OSV, `pip-audit`).
- Ideas: SPDX input, a known-good allowlist for planned changes, dependency-graph depth (direct vs transitive), and a Markdown report for pull-request comments.
