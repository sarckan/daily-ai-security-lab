# 018 · Archive Safety Inspector

▶ **Watch the 30-second demo:** [demo.mp4](demo.mp4)

**Category:** Python Tooling · **Language:** Python 3.11+ · **Dependencies:** none (standard library)

Checks a `.zip` or `.tar` (`.tar.gz`, `.tgz`, `.tar.bz2`, `.tar.xz`) archive **before** you extract it. It reads only the archive's metadata (names, sizes, modes, link targets), never writes a file to disk, and flags every entry that could escape the extraction folder, overwrite something, or fill your disk. Each finding has a rule, a severity and the offending entry, and the archive gets a 0-100 risk score with a SAFE / REVIEW / DANGEROUS verdict.

## Why it matters

"Just unzip it" is one of the oldest footguns in software. A crafted entry named `../../etc/cron.d/backdoor` (Zip Slip) or a symlink pointing at `~/.ssh` lets an archive write outside the folder you chose; a 20 KB entry that inflates to gigabytes takes down a worker; two entries that differ only in case silently overwrite each other on macOS and Windows. Upload handlers, CI pipelines that unpack artifacts, ML pipelines that pull model and dataset bundles and plugin installers all extract untrusted archives. A quick metadata check before extraction is cheap and catches all of these.

## How it works

1. **Read metadata only.** `zipfile` / `tarfile` list every member into a common `Entry` (name, size, compressed size, kind, mode, link target). Zip symlinks are detected from the Unix mode in `external_attr`; their target is the tiny entry body.
2. **Check every entry.**

   | Rule | Severity | Fires when |
   |---|---|---|
   | `PATH_TRAVERSAL` | critical | the normalised path climbs out with `..` (also `\` separators) |
   | `LINK_ESCAPE` | critical | a symlink or hard link resolves outside the folder or is absolute |
   | `ABSOLUTE_PATH` | high | the name starts with `/`, `//` or a drive letter like `C:` |
   | `BOMB_RATIO` | high | an entry of at least 1 MiB has a compression ratio above 100:1 |
   | `SETUID_BIT` | high | a file carries setuid or setgid bits |
   | `DUPLICATE_ENTRY` | medium | two entries normalise to the same path, ignoring case |
   | `SPECIAL_FILE` | medium | a tar contains a device or FIFO |
   | `TOTAL_SIZE` | medium | everything together inflates above 1 GiB |
   | `TOO_MANY_ENTRIES` | low | more than 10,000 entries |

3. **Score.** Each finding adds its weight (critical 40, high 30, medium 15, low 5), capped at 100. No findings: `SAFE`; score below 40: `REVIEW`; otherwise `DANGEROUS`.

Exit codes: `0` below `--threshold` (default 40), `1` at or above it, `2` file missing or not an archive. Put it in front of any `extractall()`.

## How to run

```bash
cd projects/018-archive-safety-inspector
python archive_inspector.py --demo
python archive_inspector.py path/to/upload.zip --json
python -m pytest -q
```

`--demo` builds a small `release.zip` in a temporary folder with one example of most attacks and inspects it (nothing is extracted).

## Example output

`python archive_inspector.py --demo`:

```text
Archive: release.zip  (7 entries, 20,971,602 B uncompressed)
!! PATH_TRAVERSAL   critical ../../etc/cron.d/backdoor
      - '..' climbs out of the extraction folder
XX ABSOLUTE_PATH    high     /usr/local/bin/update.sh
      - path is absolute
XX BOMB_RATIO       high     data/zeros.bin
      - 20,971,520 B from 20,387 B (ratio 1,029:1)
~  DUPLICATE_ENTRY  medium   app/Config.yml
      - collides with 'app/config.yml'; one overwrites the other
!! LINK_ESCAPE      critical app/keys
      - symlink -> ../../../home/user/.ssh points outside the folder
Risk: 100/100  verdict: DANGEROUS  (5 findings)
```

## Limitations & ideas

- Sizes come from the archive headers. A forged zip header can under-report the uncompressed size; a streaming check that stops after N bytes while decompressing would close that gap.
- Nested archives (a zip inside a zip) are not opened recursively.
- Unicode look-alike names and NTFS alternate data streams (`file.txt:evil`) are not checked yet.
- Ideas: a `--safe-extract DEST` mode that extracts only clean entries, recursion into nested archives, 7z/rar support via optional libraries, and a SARIF output for code-scanning dashboards.
