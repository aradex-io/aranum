---
service: print
title: Network Print Services (JetDirect / PJL / LPD)
ports: 9100, 515
aliases: jetdirect, pdl-datastream, lpd, printer
---

# Network print — quick wins

**When you see it:** 9100/tcp (raw/JetDirect/PJL) or 515/tcp (LPD) open → a network printer or
print server. PJL over 9100 **can** expose a filesystem, NVRAM, and captured print jobs — but
a dispatcher hit alone proves only that the device answered to `@PJL INFO ID` /
`PRODINFO` / `STATUS`. Filesystem, NVRAM, and captured-job access each need a separate probe
(`PRET` or raw `FSDIRLIST`/`FSUPLOAD`) before you claim them. PRET automates the full abuse
path; the dispatcher only fingerprints.

> Authorized testing only. Triage below is read-only (`nmap -sV pjl-ready-message`, a short
> PJL info query, and a one-byte LPD short-form queue probe). PJL filesystem writes / NVRAM
> changes / job capture (marked ✏️) alter device state — get sign-off; some PJL commands can
> brick or reset a printer, and LPD `\x02 Receive job` can be weaponized for unauthenticated
> print floods.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-print.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-print.sh` (manual-only: false; opt-in gate required: false).
- Default ports (from wiki frontmatter): `9100, 515`.
- No `ENUM_*` environment gate variables in the dispatcher source — `OUT` and credential vars (`ENUM_USER`, `ENUM_PASS`, `ENUM_HASH`) are the only inputs.

### Tool chain

`aranumtoolkit/network/dispatchers.json` records no external tool family for this dispatcher — it executes using only stdlib / kernel facilities (raw sockets, `/dev/tcp`, or a shelled builtin) and does not require a third-party binary on the operator's host.

### Phase catalog

- **1 / discovery** — Print service detection
- **2 / enumeration** — Read-side queue/device checks

### Risk & scope

- Tags: `print`.
- Priority base: `580`.
- Next action: Review JetDirect/PJL and queue exposure

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- v18 mock-listener sweep (v0.36.18): MOCK-RAN-NO-CONNECT.
- v19 mock-listener sweep v2 (v0.36.19): MOCK-REACHED-CLEAN.

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
nc -nv -w 5 H 9100                                    # raw port reachable
{ printf '\x1b%%-12345X@PJL INFO ID\r\n@PJL INFO STATUS\r\n\x1b%%-12345X'; sleep 2; } | nc -w5 H 9100
nmap -sV --script pjl-ready-message -p 9100 H          # model / ready message
nc -nv -w 5 H 515                                       # LPD reachable
```

## Decision gate after a dispatcher hit

Before running the ✏️ quick wins, read the dispatcher's evidence first:

- **JetDirect (9100)** — inspect `$OUT/<ip>/jetdirect_<port>.txt`. The dispatcher saves the
  response to `@PJL INFO ID` / `PRODINFO` / `STATUS`; grep it for a real model string, not
  just the UEL framing. `PRODINFO` typically names the firmware revision an operator uses
  to scope follow-up CVE lookups (the dispatcher does not do this lookup for you).
- **LPD (515)** — inspect `$OUT/<ip>/lpd_<port>.txt`. A `Rank`/`Owner`/`Job` block is a real
  queue dump; `no entries`, `Permission denied`, or `queue does not exist` are all treated as
  "LPD reachable" by the dispatcher (two-evidence guard) but reveal **no queue data**.
  Operators sometimes see one hit for every queue-name probe — only the Rank/Owner lines are
  job disclosure.

## Quick wins

### PJL device fingerprint + filesystem listing
```sh
python3 pret.py H pjl        # then: id / info status / fsdirlist / ls
# raw equivalent for a directory listing:
{ printf '\x1b%%-12345X@PJL FSDIRLIST NAME="0:\\" ENTRY=1 COUNT=999\r\n\x1b%%-12345X'; sleep 2; } | nc -w5 H 9100
```
*Why:* PJL exposes an on-device filesystem (`0:`, `1:`) with no auth — it stores fonts, macros,
saved jobs, and sometimes address books / stored credentials. `FSDIRLIST` walks it read-only.

### Capture / read print jobs ✏️
```sh
python3 pret.py H pjl        # then: nvram dump / capture
```
*Why:* PRET's `capture`/`nvram dump` can grab spooled documents and NVRAM (which may hold Wi-Fi
PSKs, LDAP bind creds for scan-to-folder, and admin PINs) — high-value data leakage from an
unauthenticated device.

### LPD queue enumeration
```sh
# Long-form (RFC 1179 \x03) — `lp` is the RFC-default queue, matches the dispatcher's probe
# except the dispatcher sends the short-form \x04. Try both when manually enumerating:
{ printf '\x03lp\n';     sleep 2; } | nc -w5 H 515     # long-form queue dump
{ printf '\x04lp\n';     sleep 2; } | nc -w5 H 515     # short-form status
{ printf '\x03default\n'; sleep 2; } | nc -w5 H 515    # some devices alias `default`
```
*Why:* the LPD protocol answers queue-state requests. The dispatcher only probes `lp` with
short-form `\x04`; manual enumeration against known queue names (`PASSTHRU`, `print`,
`raw`, vendor-specific) is what actually reveals a queued-job inventory and the users
submitting it. A `queue does not exist` answer confirms LPD is reachable but doesn't
disclose job data.

## aranum helpers
- `aranumtoolkit/network/enum-print.sh` — dispatcher. Two protocol branches by port:
  - **9100 (JetDirect)**: sends UEL + `@PJL INFO ID` + `@PJL INFO PRODINFO` + `@PJL INFO
    STATUS` + UEL and saves the raw response to `jetdirect_<port>.txt`. Also extracts a
    `PAGE COUNT` as an INFO log (not a hit). It never issues filesystem, NVRAM, or job-capture
    commands — those require manual PJL or PRET.
  - **515 (LPD)**: sends short-form `\x04lp\n` (RFC 1179 "show queue state (short)") and
    saves `lpd_<port>.txt`. The `--help` note in the dispatcher comments mentions `\x03`
    (long-form) but the actual probe uses `\x04`.
  - Fires a hit when **both** framing evidence AND a content-pattern match. For JetDirect
    both signals come from the same PJL response (UEL + `@PJL INFO …` keyword); for LPD it's
    non-empty response AND a Rank/Owner/`no entries`/`Permission denied`/`queue (does not
    exist|is disabled)` match. These are validation predicates on one response, not two
    independent evidence sources.
  - Dispatcher timeouts are hard-coded (`timeout 8` + `nc -w 5` for JetDirect, `timeout 6` +
    `nc -w 5` for LPD). The capability block's `--timeout` flag is parsed by the common arg
    parser but has no effect on either probe.
- See `wiki/ipp.md` for IPP/CUPS (631) on the same device.

Without nc installed the print dispatcher cannot send a raw PCL banner-grab payload to 9100 and halts with a dependency-skipping line; when nc IS present the raw banner it captures — model, firmware version — is logged under `$OUT/$ip/print_${port}.txt`.


## Gotchas
- A dispatcher hit on 9100 proves the device answered a PJL info query — nothing more. "PJL
  exposes a filesystem" is a known PJL capability; the dispatcher does not test it. Run
  `PRET … pjl` or raw `@PJL FSDIRLIST NAME="0:\\"` to confirm before claiming filesystem
  access in a finding.
- The dispatcher requires two independent evidence signals before emitting a hit — printers
  share 9100 with other raw-socket services, so single-signal matches are suppressed. Those
  signals are not independent sources; they come from the same response.
- Every `\x04lp\n` probe that reaches a reachable LPD will produce a hit, including
  `Permission denied` / `queue does not exist` responses. Treat those as "LPD reachable", not
  "job inventory disclosed". A real Rank/Owner header is logged separately as MEDIUM.
- LPD `\x02 Receive job` with no auth is a documented print-flood vector (see dispatcher
  `_hints.txt`). Do NOT exercise without explicit authorization — the dispatcher never sends
  `\x02`, but operators moving from reachability to intrusive follow-up might.
- PJL `FSINIT` / NVRAM writes can factory-reset or brick a printer — stay on `FSDIRLIST` /
  `FSUPLOAD` (read) unless sign-off covers destructive commands.
- Many printers rate-limit or drop idle 9100 connections fast — send the PJL UEL
  (`\x1b%-12345X`) wrapper and read promptly.
- Scan-to-folder / LDAP creds in NVRAM often reuse a domain service account — a strong AD
  pivot, but only after a real `nvram dump` succeeds.

## Sources
- PRET (Printer Exploitation Toolkit, RUB-SysSec); HP PJL Technical Reference; HackTricks `9100-pjl` / printer hacking; aranum ROADMAP-001 I-K.

<!-- rev10:capabilities:start -->
<!-- synced from enum-print.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--output`
- `--port`
- `--targets`
- `--timeout`

### External tools used

`nc`

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.31)

**Kind:** REAL-DAEMON — the v8 sweep brings up a real upstream daemon on an internal Docker network and runs `enum-print.sh` against its real IP, exactly as it would run against a live engagement target.

**Image:** `olbat/cupsd:latest`

**Wire-protocol surface:** olbat/cupsd serves CUPS on 631/tcp (print = IPP + LPR category; CUPS covers both).

**Live run (13DEC2026 UTC):** verdict `LIVE-REAL-FINDING`, dispatcher rc=`0`, duration `0.03s`, container IP `172.22.0.2`.

The dispatcher produced evidence against the real daemon — the enumeration logic exercised the real wire protocol and parsed a real response, not a captured-response substitute.

<!-- v8_validation:end -->

