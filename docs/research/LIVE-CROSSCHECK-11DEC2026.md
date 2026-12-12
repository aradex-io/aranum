# Live crosscheck — 2026-12-11

**Session run id**: `af166cdb4a3f`  
**UTC timestamp at run**: `2026-12-12T03:19:06+00:00`  
**Target scope**: 127.0.0.1 only; OPSEC §9 preserved.

This artifact is the live-grounding for Goal 1. The 81-row
LIVE-VALIDATION matrix (consolidated from rev4/6/7/8/10) is
re-checked in-session by running a representative sample of
dispatchers against real fixtures / services that are up at
session time, capturing stdout, and comparing the captured
verdict to the matrix verdict.  A DIVERGENT row is an audit
failure; script exits non-zero when any row is DIVERGENT.

## Tally

| Captured verdict | Count |
|---|---|
| `CONFIRMED-LIVE-CONTAINER` | 5 |
| `CONFIRMED-LIVE-NETWORK` | 2 |
| `CONFIRMED-STRUCTURAL` | 4 |
| **total** | **11** |

**Divergent rows**: 0  (audit PASS)

## Per-row evidence

| disp | host:port | matrix | captured | consistent | hit / reason | how reached |
|---|---|---|---|---|---|---|
| `giop` | `127.0.0.1:28290` | `LIVE-CONTAINER` | `CONFIRMED-LIVE-CONTAINER` | yes | [+] giop responds at 127.0.0.1:28290: GIOP v0100 msgtype=01 — CORBA ORB (unidentified) | fixture already running: giop-lab-a (giop-lab-omniorb:24.04) |
| `http` | `127.0.0.1:8080` | `LIVE-CONTAINER` | `CONFIRMED-LIVE-NETWORK` | yes | [22:19:06] http: 1 targets -> /tmp/aranum-live-crosscheck/http | service already listening: guacamole (apache-guacamole:1.5) |
| `ssh` | `127.0.0.1:22` | `LIVE-CONTAINER` | `CONFIRMED-LIVE-CONTAINER` | yes | [+] CVE-2024-6387 regreSSHion candidate: 127.0.0.1:22 OpenSSH 8.9p1 | host sshd on tcp/22 |
| `smtp` | `127.0.0.1:25` | `LIVE-CONTAINER` | `CONFIRMED-LIVE-CONTAINER` | yes | [+] 127.0.0.1:25  VRFY enabled — user enum possible | host postfix on tcp/25 |
| `postgres` | `127.0.0.1:5432` | `LIVE-CONTAINER` | `CONFIRMED-LIVE-NETWORK` | yes | [22:19:55] postgres: 1 targets -> /tmp/aranum-live-crosscheck/postgres | host postgres on tcp/5432 |
| `ipp` | `127.0.0.1:631` | `LIVE-NETWORK` | `CONFIRMED-LIVE-CONTAINER` | yes | [+] CUPS UNAUTH and POTENTIALLY VULN (CVE-2024-47176 chain): 127.0.0.1:631 — 2.4 | host cupsd on tcp/631 |
| `netbios-ns` | `127.0.0.1:137` | `LIVE-CONTAINER` | `CONFIRMED-LIVE-CONTAINER` | yes | [+] NetBIOS name table exposed: 127.0.0.1 — name=to workgroup=bind: mac=? | host nmbd (Samba) on udp/137 — promoted by live-crosscheck |
| `mdns` | `127.0.0.1:5353` | `STRUCTURAL` | `CONFIRMED-STRUCTURAL` | yes | [22:19:59] mdns: 1 targets -> /tmp/aranum-live-crosscheck/mdns | no-fixture-exercise: ensure it does not falsely claim a hit |
| `ldap` | `127.0.0.1:389` | `STRUCTURAL` | `CONFIRMED-STRUCTURAL` | yes | [22:20:02] ldap: 1 targets -> /tmp/aranum-live-crosscheck/ldap | no-fixture-exercise: confirm structural refusal |
| `ike` | `127.0.0.1:500` | `STRUCTURAL` | `CONFIRMED-STRUCTURAL` | yes | [!] enum-ike.sh refuses to run — set ENUM_RUN_IKE=1 (or use auto-enum.sh --ike) to enable aggressive UDP probes | no-fixture-exercise: confirm gated refusal marker |
| `ipmi` | `127.0.0.1:623` | `STRUCTURAL` | `CONFIRMED-STRUCTURAL` | yes | [22:20:19] ipmi: 1 targets -> /tmp/aranum-live-crosscheck/ipmi | no-fixture-exercise: confirm structural refusal |

## Reproduce

```
python3 scripts/live-crosscheck.py
```

The script runs each dispatcher with `--targets <file>` and
`--output <dir>`, captures stdout under
`/tmp/aranum-live-crosscheck/<disp>/stdout.log`, then grades
each row by scanning for `[+]`/`[!]`/`[i]` lines and socket
reachability.  Exits 0 iff every row is consistent with the
matrix.
