---
service: netbios-ns
title: NetBIOS Name Service
ports: 137
aliases: netbios-ns, nbns, nbt
---

# NetBIOS-NS — quick wins

**When you see it:** UDP 137 answering a name query → NetBIOS Name Service. It's a recon
surface: the name table leaks the host's NetBIOS name, logged-in user, workgroup/domain, and
MAC address without any auth. A workgroup that doesn't match its neighbours is a rogue-host
signal.

> Authorized testing only. Triage is read-only. Active NBNS spoofing/poisoning (Responder) is
> an on-network MITM technique — out of scope for this read-only page; noted only for context.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-netbios-ns.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-netbios-ns.sh` (manual-only: false; opt-in gate required: false).
- Default ports (from wiki frontmatter): `137`.
- Environment gates grepped from the dispatcher source:
  - `ENUM_DOMAIN`

### Tool chain

`aranumtoolkit/network/dispatchers.json` records no external tool family for this dispatcher — it executes using only stdlib / kernel facilities (raw sockets, `/dev/tcp`, or a shelled builtin) and does not require a third-party binary on the operator's host.

### Phase catalog

- **1 / discovery** — NetBIOS name table discovery
- **2 / enumeration** — Name/workgroup analysis

### Risk & scope

- Tags: `windows`, `netbios`.
- Priority base: `500`.
- Next action: Review workgroup mismatch and rogue host signals

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- v5 real-network sweep (v0.36.23): **LIVE-REAL-FINDING** against `127.0.0.1:137` (rc=0) — shared with smb container; nmbd on UDP 137

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
nmblookup -A H                          # full name table (names, group flags)
nbtscan H                                # name, user, MAC, workgroup in one line
nbtscan -r 10.10.10.0/24                 # sweep a subnet (source port 137)
nmap -sU -p 137 --script nbstat H        # NSE nbstat: names + MAC
```

## Quick wins

### Name-table dump
```sh
nmblookup -A H
```
*Why:* returns the `<00>` (workstation), `<20>` (file server), `<03>` (messenger/logged-in
user), and `<1C>/<1B>` (domain/PDC) records — you learn the hostname, whether it's a DC/file
server, and often the logged-in username, all unauthenticated.

### MAC + workgroup fingerprint
```sh
nbtscan -v H
```
*Why:* the MAC address identifies the NIC vendor (VMware/Hyper-V/physical) and the workgroup
field tells you the domain — feeds host classification and the rogue-host check below.

### Rogue-host / workgroup-mismatch sweep
```sh
# Before the dispatcher run, decide the baseline:
export ENUM_DOMAIN=CORP
nbtscan -r 10.10.10.0/24 | awk '{print $NF, $1}' | sort
```
*Why:* a host whose workgroup differs from the rest of the subnet (e.g. `WORKGROUP` amid a
`CORP` domain) is often an unmanaged/rogue device or an attacker box — a lead worth chasing.
**The mismatch alert only fires when you set `ENUM_DOMAIN` to the expected baseline** — the
dispatcher does not derive it from neighbouring hosts. Treat any mismatch as a lead, not a
verdict: confirm by cross-referencing SMB dispatcher results and the host's domain-join state
before labeling anything "rogue".

## aranum helpers
- `aranumtoolkit/network/enum-netbios-ns.sh` — dispatcher. Prefers `nbtscan` (eight-second
  per-target timeout); falls back to `nmblookup -A` and never invokes `host` despite the
  auto-generated external-tool line below. The advertised `--port` and `--timeout` flags are
  cosmetic — the probe commands hard-code their own eight-second timeout and the parsed port
  is used only to shape output filenames, so re-running against a non-default port does not
  change what the probe does. Workgroup-mismatch detection fires only when `ENUM_DOMAIN` is
  set; without it, the dispatcher still records the name table but cannot flag rogue hosts.
- The `nmblookup` fallback also has a known field-slot mismatch: the layout comment names
  columns 1/4 for name/workgroup but the parser reads columns 2/3, which can surface `<00>`
  as the name and `-` as the workgroup. Treat an nmblookup-sourced "mismatch" with extra
  skepticism and verify by re-running `nmblookup -A H` by hand.

If neither `nbtscan` nor `nmblookup` is installed the dispatcher cannot query NetBIOS at all and emits a dependency-skipping line — install Samba's `nmblookup` or the standalone `nbtscan` package first.


## Gotchas
- UDP 137 is often filtered across VLANs even when SMB (445) is reachable — absence here doesn't mean the host is down.
- The `<03>` logged-in-user record only appears if the Messenger service registered it — modern Windows frequently omits it.
- NetBIOS is legacy; pure-SMB (445-only) hosts with NetBIOS-over-TCP disabled won't answer 137 at all.
- For the interactive/spoofing side (NBNS/LLMNR poisoning), that's Responder territory on the local segment — a different technique class.

## Sources
- `nbtscan` / `nmblookup` man pages; nmap `nbstat` NSE; HackTricks `137-138-139-pentesting-netbios`.

NetBIOS-NS name leakage is tagged as a high-severity, exploitable finding — the dispatcher writes a CRITICAL line when a host answers UDP 137 with its workstation/domain name, because that primitive is the pivot for LLMNR/NBT-NS poisoning and relay to SMB.

<!-- rev10:capabilities:start -->
<!-- synced from enum-netbios-ns.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--output`
- `--port`
- `--targets`
- `--timeout`

### External tools used

`host`, `nbtscan`

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.31)

**Kind:** REAL-DAEMON — the v8 sweep brings up a real upstream daemon on an internal Docker network and runs `enum-netbios-ns.sh` against its real IP, exactly as it would run against a live engagement target.

**Image:** `dperson/samba`

**Wire-protocol surface:** dperson/samba's nmbd serves NetBIOS Name Service on 137/udp.

**Live run (13DEC2026 UTC):** verdict `LIVE-REAL-FINDING`, dispatcher rc=`0`, duration `0.04s`, container IP `172.22.0.2`.

The dispatcher produced evidence against the real daemon — the enumeration logic exercised the real wire protocol and parsed a real response, not a captured-response substitute.

<!-- v8_validation:end -->

