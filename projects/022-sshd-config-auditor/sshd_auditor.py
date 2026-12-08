"""SSH Server Config Auditor: offline hardening check for an OpenSSH ``sshd_config``.

Reads one config file (no network, no running sshd) and resolves it the way
sshd does:

* keywords are case-insensitive, ``Keyword value`` and ``Keyword=value`` both work;
* the FIRST value of a keyword wins, later duplicates are ignored (reported as notes);
* a ``Match`` block overrides the global values for the connections it matches;
* a keyword that is absent takes the OpenSSH default (e.g. PasswordAuthentication yes);
* ``Include`` lines are noted but not followed (audit the included files separately).

The effective settings are checked against 15 rules. Each finding has a rule id,
severity, line number and, inside a Match block, its condition. The config gets a
0-100 risk score, an A-F grade and CI exit codes.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

WEIGHTS: dict[str, int] = {"critical": 40, "high": 20, "medium": 8, "low": 3}
LABEL = {"critical": "CRIT", "high": "HIGH", "medium": "MED ", "low": "LOW "}
GRADES = [(10, "A"), (25, "B"), (45, "C"), (70, "D"), (101, "F")]

# OpenSSH 9.x defaults for the keywords the rules look at.
DEFAULTS: dict[str, str] = {
    "permitrootlogin": "prohibit-password", "passwordauthentication": "yes",
    "permitemptypasswords": "no", "kbdinteractiveauthentication": "yes", "usepam": "no",
    "x11forwarding": "no", "maxauthtries": "6", "logingracetime": "120",
    "clientaliveinterval": "0", "permittunnel": "no", "gatewayports": "no",
    "allowtcpforwarding": "yes",
}
ALIASES = {"challengeresponseauthentication": "kbdinteractiveauthentication",
           "pubkeyacceptedkeytypes": "pubkeyacceptedalgorithms"}
WEAK_CIPHER = re.compile(r"cbc|3des|arcfour|blowfish|cast128")
WEAK_MAC = re.compile(r"md5|sha1|umac-64|ripemd")
WEAK_KEX = re.compile(r"sha1$|group1-")
WEAK_KEY_ALG = re.compile(r"^ssh-(rsa|dss)")
PRETTY = {"permittunnel": "PermitTunnel", "gatewayports": "GatewayPorts"}
MAX_TRIES = 4
MAX_GRACE = 60


@dataclass
class Setting:
    key: str     # canonical lower-case keyword
    value: str
    line: int
    name: str = ""                       # keyword as written in the file


@dataclass
class Block:
    condition: str                       # "global" or e.g. "User backup"
    line: int
    settings: dict[str, Setting] = field(default_factory=dict)


@dataclass
class Finding:
    rule: str
    severity: str
    line: int                            # 0 = keyword absent, OpenSSH default applies
    scope: str
    detail: str
    fix: str


@dataclass
class Report:
    source: str
    settings: int
    blocks: list[Block]
    findings: list[Finding]
    notes: list[str]

    @property
    def score(self) -> int:
        return min(100, sum(WEIGHTS[f.severity] for f in self.findings))

    @property
    def grade(self) -> str:
        grade = next(g for limit, g in GRADES if self.score < limit)
        if any(f.severity == "critical" for f in self.findings) and grade < "D":
            grade = "D"                  # a critical finding never grades better than D
        return grade

    @property
    def exit_code(self) -> int:
        return {"A": 0, "B": 0, "C": 1, "D": 1, "F": 2}[self.grade]


def parse(text: str) -> tuple[list[Block], list[str], int]:
    """Split the config into the global block and Match blocks (first value wins)."""
    blocks, notes, count = [Block("global", 0)], [], 0
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"([A-Za-z][A-Za-z0-9]*)(?:\s*=\s*|\s+)(.*)", line)
        if not m:
            notes.append(f"L{no}: cannot parse '{line}'")
            continue
        key, value = m[1].lower(), m[2].strip().strip('"')
        key = ALIASES.get(key, key)
        if key == "match":
            blocks.append(Block(value, no))
        elif key == "include":
            notes.append(f"L{no}: Include {value} not followed, audit those files too")
        else:
            count += 1
            table = blocks[-1].settings
            if key in table:
                notes.append(f"L{no}: {m[1]} {value} ignored, L{table[key].line} set it first")
            else:
                table[key] = Setting(key, value, no, m[1])
    return blocks, notes, count


def seconds(value: str) -> int:
    """Parse sshd time values such as ``30``, ``2m`` or ``1m30s``."""
    units = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
    return sum(int(n) * units[u] for n, u in re.findall(r"(\d+)([smhdw]?)", value.lower()))


def weak_tokens(value: str, pattern: re.Pattern[str]) -> list[str]:
    """Algorithms a list value enables that match ``pattern`` ('-' removals add nothing)."""
    if value.startswith("-"):
        return []
    return [a for a in value.lstrip("+^").split(",") if pattern.search(a.strip())]


def check(eff: dict[str, Setting], own: set[str], scope: str) -> list[Finding]:
    """Apply every rule to one effective config; keep findings caused by ``own`` keys."""
    out: list[Finding] = []

    def val(key: str) -> str:
        return eff[key].value.lower() if key in eff else DEFAULTS.get(key, "")

    def add(rule: str, sev: str, keys: tuple[str, ...], detail: str, fix: str) -> None:
        set_here = sorted((k for k in keys if k in eff), key=lambda k: k not in own)
        if scope != "global" and not any(k in own for k in keys):
            return                       # inherited from global: reported there already
        line = eff[set_here[0]].line if set_here else 0
        out.append(Finding(rule, sev, line, scope, detail + ("" if set_here else " (default)"), fix))

    if val("permitrootlogin") == "yes":
        add("ROOT_LOGIN", "critical", ("permitrootlogin",),
            "PermitRootLogin yes: root can log in with a password", "PermitRootLogin no")
    if val("permitemptypasswords") == "yes":
        add("EMPTY_PASSWORDS", "critical", ("permitemptypasswords",),
            "PermitEmptyPasswords yes: no password needed", "PermitEmptyPasswords no")
    if "1" in val("protocol").replace(" ", "").split(","):
        add("PROTOCOL_1", "critical", ("protocol",), "Protocol 1 is broken", "delete Protocol")
    if val("passwordauthentication") == "yes":
        add("PASSWORD_AUTH", "high", ("passwordauthentication",),
            "PasswordAuthentication yes: brute-forceable", "PasswordAuthentication no")
    elif val("usepam") == "yes" and val("kbdinteractiveauthentication") == "yes":
        add("PAM_PASSWORDS", "high", ("kbdinteractiveauthentication", "usepam"),
            "passwords still work via PAM keyboard-interactive", "KbdInteractiveAuthentication no")
    for key, pattern, rule, sev in (("ciphers", WEAK_CIPHER, "WEAK_CIPHER", "high"),
                                    ("kexalgorithms", WEAK_KEX, "WEAK_KEX", "high"),
                                    ("macs", WEAK_MAC, "WEAK_MAC", "medium"),
                                    ("hostkeyalgorithms", WEAK_KEY_ALG, "WEAK_KEY_ALG", "medium"),
                                    ("pubkeyacceptedalgorithms", WEAK_KEY_ALG, "WEAK_KEY_ALG", "medium")):
        if key in eff and (bad := weak_tokens(eff[key].value, pattern)):
            add(rule, sev, (key,), f"{eff[key].name} enables {', '.join(bad)}",
                f"remove {', '.join(bad)}")
    if val("x11forwarding") == "yes":
        add("X11_FORWARDING", "medium", ("x11forwarding",),
            "X11Forwarding yes: server can reach the client display", "X11Forwarding no")
    tries = val("maxauthtries")
    if tries.isdigit() and int(tries) > MAX_TRIES:
        add("MAX_AUTH_TRIES", "medium", ("maxauthtries",),
            f"MaxAuthTries {tries} > {MAX_TRIES} guesses per connection", "MaxAuthTries 3")
    pivot = [k for k in ("permittunnel", "gatewayports") if val(k) not in ("no", "")]
    if pivot and val("allowtcpforwarding") != "no":
        add("NETWORK_PIVOT", "medium", tuple(pivot) + ("allowtcpforwarding",),
            " + ".join(f"{PRETTY[k]} {val(k)}" for k in pivot) + ": host can relay traffic",
            "PermitTunnel no, GatewayPorts no")
    grace = seconds(val("logingracetime"))
    if grace == 0 or grace > MAX_GRACE:
        add("LOGIN_GRACE_TIME", "low", ("logingracetime",),
            f"LoginGraceTime {grace or 'unlimited'}s keeps unauthenticated slots open",
            "LoginGraceTime 30")
    if seconds(val("clientaliveinterval")) == 0:
        add("NO_IDLE_TIMEOUT", "low", ("clientaliveinterval",),
            "ClientAliveInterval 0: idle sessions never time out", "ClientAliveInterval 300")
    if scope == "global" and not {"allowusers", "allowgroups"} & set(eff):
        out.append(Finding("NO_ACCESS_LIST", "low", 0, scope, "no AllowUsers / AllowGroups: "
                           "every local account may log in", "AllowGroups ssh-users"))
    return out


def audit_text(text: str, source: str = "sshd_config") -> Report:
    """Audit config text: the global block, then each Match block on top of it."""
    blocks, notes, count = parse(text)
    glob = blocks[0].settings
    findings = check(glob, set(glob), "global")
    for b in blocks[1:]:
        findings += check({**glob, **b.settings}, set(b.settings), f"Match {b.condition}")
    order = list(WEIGHTS)
    findings.sort(key=lambda f: (order.index(f.severity), f.line or 10**6))
    return Report(source, count, blocks, findings, notes)


def audit(path: Path) -> Report:
    return audit_text(path.read_text(encoding="utf-8"), path.name)


def render(r: Report) -> str:
    out = [f"{r.source}: {r.settings} settings, {len(r.blocks) - 1} Match block(s)"]
    for f in r.findings:
        where = f"L{f.line}" if f.line else "--"
        scope = "" if f.scope == "global" else f"  [{f.scope}]"
        out.append(f"{LABEL[f.severity]} {where:<4} {f.rule:<17} {f.detail}{scope}")
    out += [f"note {n}" for n in r.notes]
    counts = ", ".join(f"{sum(f.severity == s for f in r.findings)} {s}" for s in WEIGHTS)
    out.append(f"Risk: {r.score}/100  grade: {r.grade}  ({counts})")
    return "\n".join(out)


def to_json(r: Report) -> str:
    return json.dumps({"source": r.source, "settings": r.settings, "score": r.score,
                       "grade": r.grade, "match_blocks": [b.condition for b in r.blocks[1:]],
                       "findings": [asdict(f) for f in r.findings], "notes": r.notes}, indent=2)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Audit an OpenSSH sshd_config offline.")
    ap.add_argument("config", type=Path, help="path to an sshd_config file")
    ap.add_argument("--json", action="store_true", help="print a JSON report")
    args = ap.parse_args(argv)
    if not args.config.is_file():
        print(f"error: {args.config} not found", file=sys.stderr)
        return 3
    report = audit(args.config)
    print(to_json(report) if args.json else render(report))
    return report.exit_code


if __name__ == "__main__":
    sys.exit(main())
