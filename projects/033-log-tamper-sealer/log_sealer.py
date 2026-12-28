"""Tamper-evident log sealer.

Seals a text log into a keyed HMAC-SHA256 hash chain stored in a sidecar
``.seal`` file, then verifies a log against that seal and pinpoints every
line that was modified, deleted, inserted, moved, truncated or appended.

The signing key ratchets forward (``k[e+1] = SHA256("ratchet" || k[e])``)
every ``ratchet_every`` lines, so a logger that keeps only its current epoch
key cannot be made to forge entries from earlier epochs.

Exit codes for ``verify``: 0 INTACT, 1 TAMPERED, 2 SEAL INVALID, 3 error.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from pathlib import Path

VERSION = 1
DIGEST_HEX = 32  # 128-bit line digests
MAC_HEX = 32  # 128-bit chain MACs per entry
GENESIS = b"\x00" * 16


def epoch_key(master: bytes, epoch: int) -> bytes:
    """Return the signing key for ``epoch`` by ratcheting from the master key."""
    key = hmac.new(master, b"log-sealer/epoch0", hashlib.sha256).digest()
    for _ in range(epoch):
        key = hashlib.sha256(b"ratchet" + key).digest()
    return key


def line_digest(line: str) -> str:
    """SHA-256 of one log line (without its newline), truncated to 128 bits."""
    return hashlib.sha256(line.encode("utf-8")).hexdigest()[:DIGEST_HEX]


def chain_mac(key: bytes, prev: bytes, index: int, digest: str) -> bytes:
    """MAC of entry ``index``: binds the previous MAC, the position and the line digest."""
    msg = prev + index.to_bytes(8, "big") + bytes.fromhex(digest)
    return hmac.new(key, msg, hashlib.sha256).digest()[: MAC_HEX // 2]


def read_lines(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8").splitlines()


def seal(lines: list[str], master: bytes, ratchet_every: int = 100) -> dict:
    """Build the seal document for ``lines``."""
    if ratchet_every < 1:
        raise ValueError("ratchet_every must be >= 1")
    entries: list[dict[str, str]] = []
    prev = GENESIS
    key, key_epoch = epoch_key(master, 0), 0
    for i, line in enumerate(lines):
        if i // ratchet_every != key_epoch:
            key = hashlib.sha256(b"ratchet" + key).digest()
            key_epoch += 1
        d = line_digest(line)
        prev = chain_mac(key, prev, i, d)
        entries.append({"d": d, "m": prev.hex()})
    head = hmac.new(epoch_key(master, 0), b"head" + prev + len(lines).to_bytes(8, "big"),
                    hashlib.sha256).hexdigest()
    return {"version": VERSION, "algo": "HMAC-SHA256", "ratchet_every": ratchet_every,
            "lines": len(lines), "entries": entries, "head": head}


@dataclass
class Finding:
    kind: str  # MODIFIED, DELETED, INSERTED, MOVED, TRUNCATED, APPENDED
    sealed_line: int | None  # 1-based line number in the sealed original
    current_line: int | None  # 1-based line number in the log being verified
    text: str = ""

    def describe(self) -> str:
        where = []
        if self.sealed_line is not None:
            where.append(f"sealed line {self.sealed_line}")
        if self.current_line is not None:
            where.append(f"now line {self.current_line}")
        snippet = self.text if len(self.text) <= 60 else self.text[:57] + "..."
        return f"{self.kind:<9} {' -> '.join(where)}" + (f': "{snippet}"' if snippet else "")


@dataclass
class Report:
    verdict: str  # INTACT, TAMPERED, SEAL INVALID
    sealed: int
    current: int
    findings: list[Finding] = field(default_factory=list)
    seal_error: str = ""

    @property
    def exit_code(self) -> int:
        return {"INTACT": 0, "TAMPERED": 1, "SEAL INVALID": 2}[self.verdict]


def check_seal(doc: dict, master: bytes) -> str:
    """Re-derive the MAC chain from the stored digests. Returns '' if valid, else a reason."""
    try:
        entries, every, count = doc["entries"], int(doc["ratchet_every"]), int(doc["lines"])
    except (KeyError, TypeError, ValueError):
        return "seal file is malformed"
    if doc.get("version") != VERSION or every < 1:
        return "unsupported seal version or ratchet setting"
    if count != len(entries):
        return f"line count {count} does not match {len(entries)} entries"
    prev = GENESIS
    key, key_epoch = epoch_key(master, 0), 0
    for i, entry in enumerate(entries):
        if i // every != key_epoch:
            key = hashlib.sha256(b"ratchet" + key).digest()
            key_epoch += 1
        try:
            expected = chain_mac(key, prev, i, entry["d"])
        except (KeyError, ValueError, TypeError):
            return f"entry {i + 1} is malformed"
        if not hmac.compare_digest(expected.hex(), str(entry.get("m", ""))):
            return f"chain MAC broken at entry {i + 1} (wrong key or edited seal)"
        prev = expected
    head = hmac.new(epoch_key(master, 0), b"head" + prev + count.to_bytes(8, "big"),
                    hashlib.sha256).hexdigest()
    if not hmac.compare_digest(head, str(doc.get("head", ""))):
        return "head MAC mismatch (entries removed from the end of the seal?)"
    return ""


def diff_lines(sealed: list[str], lines: list[str]) -> list[Finding]:
    """Align sealed digests with the current lines and classify every difference."""
    current = [line_digest(x) for x in lines]
    findings: list[Finding] = []
    deleted: dict[str, list[int]] = {}
    inserted: dict[str, list[int]] = {}
    ops = SequenceMatcher(a=sealed, b=current, autojunk=False).get_opcodes()
    for tag, a0, a1, b0, b1 in ops:
        if tag == "equal":
            continue
        pairs = min(a1 - a0, b1 - b0) if tag == "replace" else 0
        for k in range(pairs):
            findings.append(Finding("MODIFIED", a0 + k + 1, b0 + k + 1, lines[b0 + k]))
        for i in range(a0 + pairs, a1):
            deleted.setdefault(sealed[i], []).append(i)
        for j in range(b0 + pairs, b1):
            inserted.setdefault(current[j], []).append(j)
    # A line deleted in one place and inserted elsewhere was moved.
    for d in list(deleted):
        while deleted[d] and inserted.get(d):
            i, j = deleted[d].pop(0), inserted[d].pop(0)
            findings.append(Finding("MOVED", i + 1, j + 1, lines[j]))
    # Removed lines at the very end are a truncation; new lines after the
    # last sealed line are appended (not covered by the seal, but not tampering).
    tag, a0, a1, b0, b1 = ops[-1] if ops else ("equal", 0, 0, 0, 0)
    truncated = set(range(a0, a1)) if tag == "delete" and b1 == len(current) else set()
    appended = set(range(b0, b1)) if tag == "insert" and a1 == len(sealed) else set()
    for idxs in deleted.values():
        for i in idxs:
            findings.append(Finding("TRUNCATED" if i in truncated else "DELETED", i + 1, None))
    for idxs in inserted.values():
        for j in idxs:
            findings.append(Finding("APPENDED" if j in appended else "INSERTED", None, j + 1, lines[j]))
    findings.sort(key=lambda f: (f.current_line or f.sealed_line or 0, f.sealed_line or 0))
    return findings


def verify(lines: list[str], doc: dict, master: bytes) -> Report:
    """Verify ``lines`` against a seal document."""
    error = check_seal(doc, master)
    if error:
        return Report("SEAL INVALID", int(doc.get("lines", 0) or 0), len(lines), seal_error=error)
    sealed = [e["d"] for e in doc["entries"]]
    findings = diff_lines(sealed, lines)
    tampered = any(f.kind != "APPENDED" for f in findings)
    return Report("TAMPERED" if tampered else "INTACT", len(sealed), len(lines), findings)


def get_key(arg: str | None) -> bytes:
    value = arg or os.environ.get("LOG_SEAL_KEY", "")
    if not value:
        raise SystemExit("error: pass --key or set LOG_SEAL_KEY")
    return value.encode("utf-8")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Seal a log with an HMAC hash chain and verify it.")
    sub = p.add_subparsers(dest="cmd", required=True)
    ps = sub.add_parser("seal", help="write LOG.seal next to the log")
    ps.add_argument("log", type=Path)
    ps.add_argument("--key", help="secret key (default: $LOG_SEAL_KEY)")
    ps.add_argument("--ratchet-every", type=int, default=100, help="lines per key epoch")
    ps.add_argument("-o", "--output", type=Path, help="seal path (default: LOG.seal)")
    pv = sub.add_parser("verify", help="check a log against its seal")
    pv.add_argument("log", type=Path)
    pv.add_argument("--seal", type=Path, help="seal path (default: LOG.seal)")
    pv.add_argument("--key", help="secret key (default: $LOG_SEAL_KEY)")
    pv.add_argument("--json", action="store_true", help="machine-readable output")
    args = p.parse_args(argv)
    try:
        master = get_key(args.key)
        lines = read_lines(args.log)
        if args.cmd == "seal":
            out = args.output or args.log.with_name(args.log.name + ".seal")
            doc = seal(lines, master, args.ratchet_every)
            out.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
            epochs = (len(lines) - 1) // args.ratchet_every + 1 if lines else 0
            print(f"sealed {len(lines)} lines in {epochs} key epoch(s) -> {out}")
            print(f"head {doc['head'][:16]}...")
            return 0
        seal_path = args.seal or args.log.with_name(args.log.name + ".seal")
        doc = json.loads(seal_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3
    report = verify(lines, doc, master)
    if args.json:
        print(json.dumps({"verdict": report.verdict, "sealed_lines": report.sealed,
                          "current_lines": report.current, "seal_error": report.seal_error,
                          "findings": [f.__dict__ for f in report.findings]}, indent=2))
        return report.exit_code
    print(f"{args.log.name}: {report.current} lines, seal covers {report.sealed}")
    if report.seal_error:
        print(f"  seal check failed: {report.seal_error}")
    for f in report.findings:
        print("  " + f.describe())
    counts: dict[str, int] = {}
    for f in report.findings:
        counts[f.kind] = counts.get(f.kind, 0) + 1
    summary = ", ".join(f"{n} {k.lower()}" for k, n in counts.items())
    print(f"-> {report.verdict}" + (f" ({summary})" if summary else ""))
    return report.exit_code


if __name__ == "__main__":
    sys.exit(main())
