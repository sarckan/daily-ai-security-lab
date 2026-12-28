# 033 · Tamper-Evident Log Sealer

▶ **Watch the 30-second demo:** [demo.mp4](demo.mp4)

**Category:** Security · **Language:** Python 3.11+ · **Dependencies:** none (standard library)

Seals a text log into a **keyed HMAC-SHA256 hash chain** stored next to it (`auth.log.seal`), then verifies a log against that seal and pinpoints **every** line that was modified, deleted, inserted, moved, truncated or appended. Whoever edits the log without the key cannot produce a matching seal.

## Why it matters

The first thing an intruder with root does is clean up after themselves: delete the `Accepted password` line, rewrite the `sudo useradd` entry, cut the tail of the log. A plain checksum only says "something changed". A hash chain says *what* changed and *where*, and because every entry is bound to the one before it and to its position, lines cannot be silently dropped, reordered or replayed. This is the idea behind tamper-evident audit logs, certificate-transparency logs and forward-secure logging (Schneier & Kelsey, Bellare & Yee).

## How it works

1. **Digest every line.** `d[i] = SHA-256(line)` truncated to 128 bits.
2. **Chain them.** `m[i] = HMAC(k[epoch], m[i-1] ‖ i ‖ d[i])`, starting from a zero block. Each MAC covers the previous MAC and the line number, so the chain breaks if anything is removed, reordered or inserted.
3. **Ratchet the key.** Every `--ratchet-every` lines (default 100) the key moves forward: `k[e+1] = SHA-256("ratchet" ‖ k[e])`. A logger that keeps only its current key cannot forge entries from earlier epochs (forward security); the verifier derives all epoch keys from the master key.
4. **Seal the head.** A final `head` MAC binds the last chain value and the line count, so dropping entries from the end of the seal is caught too.
5. **Verify the seal.** Recompute the chain from the stored digests. Any mismatch (wrong key, edited seal) → `SEAL INVALID`.
6. **Diff the log.** Align the sealed digests with the current lines (`difflib.SequenceMatcher`) and classify each difference: `MODIFIED`, `DELETED`, `INSERTED`, `MOVED` (deleted in one place, inserted in another), `TRUNCATED` (lines missing at the end) and `APPENDED` (new lines after sealing, reported but not counted as tampering).

## How to run

```bash
cd projects/033-log-tamper-sealer
python log_sealer.py seal examples/auth.log --key demo-key
python log_sealer.py verify examples/auth_tampered.log --seal examples/auth.log.seal --key demo-key
python -m pytest -q
```

The key can also come from the `LOG_SEAL_KEY` environment variable (better than the command line in real use).
Options: `seal --ratchet-every 50 -o other.seal`, `verify --json`.
Exit codes for `verify`: `0` INTACT, `1` TAMPERED, `2` SEAL INVALID, `3` unreadable file.

## Example output

```text
$ python log_sealer.py seal examples/auth.log --key demo-key
sealed 12 lines in 1 key epoch(s) -> examples/auth.log.seal
head d16ebcad88dc1987...
```

`examples/auth_tampered.log` is the same log after an "intruder" hid their tracks: the password login was rewritten as a key login, the `useradd -o -u 0` line was deleted, a fake session line was added and the last line was cut.

```text
$ python log_sealer.py verify examples/auth_tampered.log --seal examples/auth.log.seal --key demo-key
auth_tampered.log: 11 lines, seal covers 12
  MODIFIED  sealed line 6 -> now line 6: "Dec 28 09:02:14 web01 sshd[1391]: Accepted publickey for ..."
  DELETED   sealed line 7
  INSERTED  now line 10: "Dec 28 10:20:30 web01 sshd[1502]: session opened for user..."
  TRUNCATED sealed line 12
-> TAMPERED (1 modified, 1 deleted, 1 inserted, 1 truncated)
```

With the wrong key the seal itself is rejected:

```text
$ python log_sealer.py verify examples/auth.log --key wrong-key
auth.log: 12 lines, seal covers 12
  seal check failed: chain MAC broken at entry 1 (wrong key or edited seal)
-> SEAL INVALID
```

## Limitations & ideas

- **Seal after the fact.** The chain only protects lines that existed when you sealed. Seal often (cron, logrotate hook) or seal line by line inside the logger, and ship the seal (or just the `head`) to another machine, otherwise an attacker can delete log *and* seal.
- **Shared secret.** Anyone with the master key can re-seal a forged log. Keep the key off the logging host and let the host keep only its current epoch key; a public-key variant (signatures per epoch) would let anyone verify without being able to forge.
- Deleted lines are reported by position only: the seal stores digests, not the original text.
- Whole-line granularity; a 128-bit digest per line makes the seal roughly 100 bytes per log line.
- Ideas: a streaming `tail -f` sealer, Merkle-tree checkpoints for O(log n) proofs of a single line, anchoring the head in a transparency log, and a journald / JSON-lines mode.
