---
service: snmp
title: SNMP
ports: 161/udp, 162/udp
aliases: snmp-trap
---

# SNMP — quick wins

**When you see it:** 161/udp open and a community string works (default `public` read,
`private` read-write). SNMP is a goldmine — it leaks users, processes, installed software,
network interfaces, routes, ARP, and sometimes plaintext credentials, all unauthenticated
beyond a guessable string.

> Authorized testing only. Reads are **non-mutating but active and noisy** — the dispatcher
> brute-forces community strings against every host, then walks MIBs on each accepted
> string, then runs `snmp-info` / `snmp-sysdescr` / `snmp-interfaces` NSE against UDP/161
> on every target. Expect one authentication-failure syslog per tried community per host.
> A write-community change (✏️) alters device config — get explicit sign-off and revert.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-snmp.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-snmp.sh` (manual-only: false; opt-in gate required: false).
- Default ports (from wiki frontmatter): `161/udp, 162/udp`.
- No `ENUM_*` environment gate variables in the dispatcher source — `OUT` and credential vars (`ENUM_USER`, `ENUM_PASS`, `ENUM_HASH`) are the only inputs.

### Tool chain

The dispatcher invokes the following external tool families (from `aranumtoolkit/network/dispatchers.json`):
- `nmap`
- `snmp`

### Phase catalog

- **1 / discovery** — Community-string probe
- **2 / enumeration** — SNMP system check

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- v17 real-daemon sweep (v0.36.17): LIVE-REAL-FINDING.
- v5 real-network sweep (v0.36.23): **LIVE-REAL-FINDING** against `127.0.0.1:161` (rc=0) — net-snmpd, public community accepts GET

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
snmp-check -c public H                 # one-shot human-readable dump (best first look)
onesixtyone -c /usr/share/seclists/Discovery/SNMP/snmp.txt H   # brute the community string
snmpwalk -v2c -c public H 1.3.6.1.2.1.1 # sysDescr/sysName — confirm + OS fingerprint
```

## Decision gate after dispatcher evidence

Before running any manual walk, open what the dispatcher saved:
- **`$OUT/onesixtyone.txt`** — accepted-community lines in the form
  `<ip> [<community>] <sysDescr>`. The community in brackets, not `public` by default,
  is what you reuse for further walks. Every accepted-community line is also emitted as
  an INFO hit ("default/common string, info-disclosure") — count them, don't just scan.
- **`$OUT/<ip>/walk_<community>.txt`** — full v2c walk on that community.
- **`$OUT/<ip>/users_<community>.txt`** + **`procs_<community>.txt`** +
  **`shares_<community>.txt`** — targeted pulls for Windows local users
  (`1.3.6.1.4.1.77.1.2.25`), host-resources running processes
  (`1.3.6.1.2.1.25.4.2.1.2`), and Windows shares (`1.3.6.1.4.1.77.1.2.27`).
- **`$OUT/nmap-snmp.{nmap,gnmap,xml}`** — `snmp-info`, `snmp-sysdescr`, and
  `snmp-interfaces` on UDP/161. The dispatcher does NOT run `snmp-brute`; community brute
  force is `onesixtyone`'s job above.

Then branch: Windows device → users/processes/shares walks already pulled;
network-gear sysDescr → Cisco config-exfil path below; no v1/v2c response at all →
manual SNMPv3 enumeration.

## Quick wins

### Full MIB walk → users, software, processes
```sh
snmpwalk -v2c -c public H .1                       # everything (noisy but complete)
snmpwalk -v2c -c public H 1.3.6.1.4.1.77.1.2.25    # Windows local usernames
snmpwalk -v2c -c public H 1.3.6.1.2.1.25.4.2.1.2   # running processes
snmpwalk -v2c -c public H 1.3.6.1.2.1.25.6.3.1.2   # installed software
snmpwalk -v2c -c public H 1.3.6.1.2.1.25.4.2.1.5   # process command-line args (creds!)
```
*Why:* the host-resources + Windows MIBs expose usernames, software versions (CVE pivot),
and full process command lines — service accounts often pass passwords on the cmdline.

### Grab network layout
```sh
snmpwalk -v2c -c public H 1.3.6.1.2.1.4.22.1.2     # ARP table (neighbours)
snmpwalk -v2c -c public H 1.3.6.1.2.1.4.21         # routing table
snmpwalk -v2c -c public H 1.3.6.1.2.1.2.2.1.6      # interface MACs
```
*Why:* maps the internal network for pivoting from a single reachable host.

### Cisco / network-gear config exfil
```sh
snmpwalk -v2c -c public H 1.3.6.1.4.1.9.9.91        # Cisco; look for community/enable
# RW community + TFTP: copy running-config off the device
```
*Why:* with a RW community, network gear will TFTP its running-config (with hashed/plaintext
secrets) to your server — classic credential capture.

### Write-community config change ✏️
```sh
snmpset -v2c -c private H <OID> <type> <value>      # only with sign-off; revert after
```
*Why:* `private`/RW community lets you change device config (routes, SNMP users, gear
running-config push). High blast radius — confirm scope first.

### SNMPv3 user enumeration
```sh
nmap -sU -p161 --script snmp-info,snmp-brute H
snmpwalk -v3 -l noAuthNoPriv -u OPERATOR H 1.3.6.1.2.1.1  # valid user = different error
```
*Why:* even v3 leaks valid usernames via differing error responses → targeted password attack.

## aranum helpers
- `aranumtoolkit/network/enum-snmp.sh` — dispatcher. Per campaign, four stages:
  1. **Community list** — writes 16 built-in defaults (`public`, `private`, `community`,
     `manager`, `admin`, `cisco`, `router`, `default`, `read`, `write`, `snmp`, `secret`,
     `network`, `guest`, `ilmi`, `root`) to `_communities.txt`, then appends
     `/usr/share/seclists/Discovery/SNMP/common-snmp-community-strings.txt` if present
     and sorts-unique the result.
  2. **onesixtyone sweep** — brute-forces every IP in the campaign with that list
     (`-w 100`), parses each `^<ip> [<community>] <sysDescr>` line, and emits one
     "SNMP accepted community" INFO hit per accepted response.
  3. **Targeted walks** — for every accepted (ip, community), runs four snmpwalks with
     v2c: full walk (`walk_<community>.txt`), Windows local users
     (`1.3.6.1.4.1.77.1.2.25` → `users_<community>.txt`), running processes
     (`1.3.6.1.2.1.25.4.2.1.2` → `procs_<community>.txt`), and Windows shares
     (`1.3.6.1.4.1.77.1.2.27` → `shares_<community>.txt`). All v2c, `-t 2 -r 1` timeouts.
  4. **nmap NSE** — one fixed pass per campaign on UDP/161 against every host:
     `snmp-info,snmp-sysdescr,snmp-interfaces`. It does **not** run `snmp-brute`,
     `snmp-processes`, `snmp-win32-shares`, or any `snmp-vuln-*` scripts.
  - UDP **161 only** — the dispatcher never probes 162/UDP (traps) despite the frontmatter
    advertising it. Trap enumeration / listening is the operator's job (`snmp-check` or
    a trap receiver).
  - `--write` is parsed by the common arg parser but has **no effect** on the dispatcher;
    nothing in this script calls `snmpset`. The write example in quick wins above runs
    `snmpset` manually.
  - External tools the dispatcher actually calls: `onesixtyone`, `snmpwalk`, `nmap`
    (plus `host` via `ips_only`). The capability block below is accurate for this
    dispatcher.

## Gotchas
- UDP — no handshake; "open|filtered" is common. Confirm with an actual `snmpwalk`, not just the port state.
- Wrong community / v3-only → timeouts; try `public`, `private`, `community`, vendor defaults, then `onesixtyone` a wordlist.
- Read-only community blocks `snmpset`; the read MIBs are still the high-value loot.
- Rate-limit walks on flaky/IoT gear — a full `.1` walk can be slow or wedge cheap devices.
- `--write` on the aranum CLI is a no-op for this dispatcher — it never writes. Use a
  manual `snmpset` under explicit sign-off; do not assume the flag performed the write.
- 162/UDP traps are **not probed** — if a trap listener is in scope you need a separate
  tool (e.g. `snmptrap`, `snmptrapd`, or a dedicated receiver).

## Sources
- HackTricks `161-162-pentesting-snmp` + "SNMP RCE"; Hackviser SNMP; common MIB OID cheat sheets.

SNMP needs `snmpwalk`, `snmpbulkwalk` or `onesixtyone` — if all three are missing, the dispatcher emits a tool-not-found skipping line. Install snmp-utils or onesixtyone before running.

<!-- rev10:capabilities:start -->
<!-- synced from enum-snmp.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--targets`
- `--write`

### External tools used

`host`, `nmap`, `onesixtyone`, `snmpwalk`

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.31)

**Kind:** REAL-DAEMON — the v8 sweep brings up a real upstream daemon on an internal Docker network and runs `enum-snmp.sh` against its real IP, exactly as it would run against a live engagement target.

**Image:** `polinux/snmpd:latest`

**Wire-protocol surface:** polinux/snmpd:latest serves Net-SNMP on 161/udp with the public community. Replaces tandrup/snmpd which has been removed from Docker Hub.

**Live run (13DEC2026 UTC):** verdict `LIVE-REAL-FINDING`, dispatcher rc=`0`, duration `7.01s`, container IP `172.22.0.2`.

The dispatcher produced evidence against the real daemon — the enumeration logic exercised the real wire protocol and parsed a real response, not a captured-response substitute.

<!-- v8_validation:end -->

