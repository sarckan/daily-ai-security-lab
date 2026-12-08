# 022 · SSH Server Config Auditor

▶ **Watch the 30-second demo:** [demo.mp4](demo.mp4)

**Category:** Security · **Language:** Python 3.11+ · **Dependencies:** none (standard library)

Audits an OpenSSH `sshd_config` file **offline**: it reads the file you give it (your own server's config), never connects anywhere and never needs a running `sshd`. The file is resolved the way `sshd` resolves it (case-insensitive keywords, first value wins, `Match` blocks on top of the global section, OpenSSH defaults for anything left out), then 15 hardening rules run against the effective settings. Every finding names the rule, severity, line number and, inside a `Match` block, its condition. The config gets a 0-100 risk score, an A-F grade and CI exit codes.

## Why it matters

SSH is the front door of almost every Linux server, and its config is easy to misread. A commented-out `#PasswordAuthentication no` does not turn passwords off: the default is `yes`. A `PermitRootLogin no` added at the bottom of the file does nothing if an earlier line already said `yes`, because `sshd` keeps the **first** value. A `Match User backup` block can quietly re-enable what the global section forbids. And legacy algorithm lists (`3des-cbc`, `hmac-md5`, `diffie-hellman-group14-sha1`, `ssh-rsa`) survive for years after the clients that needed them are gone. Reading the file the way `sshd` reads it catches all of this before an internet-wide password spray does.

## How it works

1. **Parse like sshd.** Comments and blank lines are skipped; `Keyword value` and `Keyword=value` both work; keywords are case-insensitive (`ChallengeResponseAuthentication` and `PubkeyAcceptedKeyTypes` are mapped to their new names). Within each block the **first** occurrence of a keyword wins and later duplicates are listed as notes. `Match` starts a new block. `Include` is **noted, not followed**: audit the included files with a separate run.
2. **Resolve each scope.** The global block is checked with OpenSSH 9.x defaults filled in for absent keywords (e.g. `PasswordAuthentication yes`, `MaxAuthTries 6`, `LoginGraceTime 120`, `ClientAliveInterval 0`). Each `Match` block is checked as *global + its own overrides*, and only findings caused by the block's own lines are reported, tagged with `[Match <condition>]`.
3. **Apply the rules.**

   | Rule | Severity | Fires when |
   |---|---|---|
   | `ROOT_LOGIN` | critical | `PermitRootLogin yes` (the default `prohibit-password` is fine) |
   | `EMPTY_PASSWORDS` | critical | `PermitEmptyPasswords yes` |
   | `PROTOCOL_1` | critical | `Protocol` includes `1` |
   | `PASSWORD_AUTH` | high | `PasswordAuthentication yes`, set or by default |
   | `PAM_PASSWORDS` | high | passwords off, but `UsePAM yes` with keyboard-interactive still on (default) lets them back in |
   | `WEAK_CIPHER` | high | `Ciphers` enables CBC, 3DES, arcfour, blowfish or cast128 |
   | `WEAK_KEX` | high | `KexAlgorithms` enables a SHA-1 exchange (`group1-sha1`, `group14-sha1`, `group-exchange-sha1`) |
   | `WEAK_MAC` | medium | `MACs` enables MD5, SHA-1, umac-64 or RIPEMD |
   | `WEAK_KEY_ALG` | medium | `HostKeyAlgorithms` / `PubkeyAcceptedAlgorithms` enables `ssh-rsa` (SHA-1 signatures) or `ssh-dss` |
   | `X11_FORWARDING` | medium | `X11Forwarding yes` |
   | `MAX_AUTH_TRIES` | medium | `MaxAuthTries` above 4 (default 6) |
   | `NETWORK_PIVOT` | medium | `PermitTunnel` or `GatewayPorts` enabled while TCP forwarding is allowed |
   | `LOGIN_GRACE_TIME` | low | `LoginGraceTime` 0 (unlimited) or above 60 s (default 120 s) |
   | `NO_IDLE_TIMEOUT` | low | `ClientAliveInterval 0` (default): idle sessions never drop |
   | `NO_ACCESS_LIST` | low | neither `AllowUsers` nor `AllowGroups` is set |

   Algorithm lists with a `+` or `^` prefix are checked for what they add; a `-` list only removes and never fires.
4. **Score and grade.** Each finding adds its weight (critical 40, high 20, medium 8, low 3), capped at 100. Grade: A < 10, B < 25, C < 45, D < 70, F otherwise; any critical finding caps the grade at D.

Exit codes: `0` grade A/B, `1` grade C/D, `2` grade F, `3` file not found.

## How to run

```bash
cd projects/022-sshd-config-auditor
python sshd_auditor.py examples/sshd_config
python sshd_auditor.py examples/sshd_config --json
python sshd_auditor.py examples/sshd_config.hardened
python -m pytest -q
```

`examples/sshd_config` is a synthetic "default-ish" legacy config; `examples/sshd_config.hardened` is a clean baseline that grades A with no findings. To audit a real server, copy its `/etc/ssh/sshd_config` and run the tool on the copy.

## Example output

`python sshd_auditor.py examples/sshd_config`:

```text
sshd_config: 13 settings, 1 Match block(s)
CRIT L3   ROOT_LOGIN        PermitRootLogin yes: root can log in with a password
CRIT L17  EMPTY_PASSWORDS   PermitEmptyPasswords yes: no password needed  [Match User backup]
HIGH L9   WEAK_CIPHER       Ciphers enables aes128-cbc, 3des-cbc
HIGH L11  WEAK_KEX          KexAlgorithms enables diffie-hellman-group14-sha1
HIGH --   PASSWORD_AUTH     PasswordAuthentication yes: brute-forceable (default)
MED  L6   X11_FORWARDING    X11Forwarding yes: server can reach the client display
MED  L7   MAX_AUTH_TRIES    MaxAuthTries 10 > 4 guesses per connection
MED  L10  WEAK_MAC          MACs enables hmac-md5
MED  L12  WEAK_KEY_ALG      HostKeyAlgorithms enables ssh-rsa
MED  L18  NETWORK_PIVOT     PermitTunnel yes: host can relay traffic  [Match User backup]
LOW  L8   LOGIN_GRACE_TIME  LoginGraceTime 300s keeps unauthenticated slots open
LOW  --   NO_IDLE_TIMEOUT   ClientAliveInterval 0: idle sessions never time out (default)
LOW  --   NO_ACCESS_LIST    no AllowUsers / AllowGroups: every local account may log in
note L13: permitrootlogin no ignored, L3 set it first
note L14: Include /etc/ssh/sshd_config.d/*.conf not followed, audit those files too
Risk: 100/100  grade: F  (2 critical, 3 high, 5 medium, 3 low)
```

`--` means the keyword is absent and the OpenSSH default applies. Note line 13: `permitrootlogin no` looks like a fix, but `sshd` ignores it because line 3 already set the value.

## Limitations & ideas

- `Include` is not followed; run the tool on each included file too. A finding can also be masked or fixed by an included file the tool did not see.
- Defaults are those of OpenSSH 9.x. Older releases (and some distribution patches, e.g. `UsePAM yes` or a drop-in `PasswordAuthentication no`) differ; `sshd -T` on the server shows the truly effective values.
- Absent `Ciphers` / `MACs` / `KexAlgorithms` are assumed to use the modern OpenSSH defaults and are not flagged.
- `Match` conditions are not evaluated: every block is checked as if it matched.
- Ideas: a `--sshd-t` mode that reads `sshd -T` output, following `Include` globs, client-side `ssh_config` checks, and SARIF output for code-scanning dashboards.
