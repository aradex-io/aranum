---
service: ntp
title: NTP
ports: 123/udp
aliases: ntpd, network-time-protocol
---

# NTP — quick wins

**When you see it:** 123/udp open and a mode-6 `readvar` returns a variable string → version/OS/peer
config leak. If a mode-7 `monlist` request draws a large response, the host is a **CVE-2013-5211**
reflection/amplification source — an integrity/DoS finding on its own.

> Authorized testing only. Commands assume you have written authorization for the
> target. Read-only triage first; anything that writes/changes state is marked ✏️.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-ntp.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-ntp.sh` (manual-only: false; opt-in gate required: true).
- Default ports (from wiki frontmatter): `123/udp`.
- Environment gates grepped from the dispatcher source:
  - `ENUM_RUN_NTP`

### Tool chain

The dispatcher invokes the following external tool families (from `aranumtoolkit/network/dispatchers.json`):
- `nmap`

### Phase catalog

- **1 / operator-gated** — NTP mode-6/7 probe requires explicit opt-in

### Risk & scope

- Risk level: **aggressive-gated**.
- Tags: `udp`, `gated`, `amplification`.
- Priority base: `470`.
- Next action: Enable --ntp only inside approved non-internet scope

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- v17 real-daemon sweep (v0.36.17): REAL-DAEMON-CLEAN.

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
ntpq -c rv H                         # mode-6 readvar: version, system, processor, OS
ntpq -c 'rv 0 version' H             # just the version string
nmap -sU -p123 --script ntp-info H   # NSE corroboration of readvar
```

## Quick wins

### Mode-6 readvar — version/config leak
```sh
ntpq -c rv H
ntpq -c peers -c assoc H             # association / peer topology
```
*Why:* the control (mode 6) `readvar` reply discloses ntpd version, kernel/OS, processor, and peer
config unauthenticated — clean host fingerprinting and a patch-level tell for known ntpd CVEs.

> The dispatcher only sends **one** system-level `readvar` (no association id) and truncates the
> reply to 400 chars; use `ntpq -c peers` + `ntpq -c 'rv <assocID>'` by hand for peer topology —
> those probes are not in the dispatcher's output.

### Mode-7 monlist — amplification precondition (CVE-2013-5211)
```sh
nmap -sU -p123 --script ntp-monlist H
```
*Why:* a `MON_GETLIST` response returns the last clients the server talked to — a big-amplitude
reflection vector and a list of hosts that recently synced. **The dispatcher treats any reply
longer than eight bytes as a lead** — it does not inspect opcode, error status, list contents,
or amplification ratio. Confirm a valid monlist response (and the actual response-to-request
ratio) by hand before reporting it as an amplification finding. Do **not** drive amplification
against arbitrary/internet-facing addresses.

## aranum helpers
- `aranumtoolkit/network/enum-ntp.sh` — dispatcher (mode-6 readvar + single mode-7 monlist probe; stdlib socket, nmap `ntp-info`/`ntp-monlist` fallback).
  **AGGRESSIVE / opt-in:** gated behind `ENUM_RUN_NTP=1` (or `auto-enum.sh --ntp`) because monlist is an amplification vector.
  Note that the nmap fallback **only** runs when the raw Python probe produced an empty file —
  a successful mode-6 reply therefore suppresses NSE corroboration for a missed mode-7 reply (or
  vice versa). The NSE output is also written to a separate `ntp_nmap_<port>.txt` which the
  dispatcher's own hit/critical checks never scan, so any NSE-only finding will not raise an
  alert. Review that file manually whenever the raw probe missed one of the two modes.

## Gotchas
- monlist was removed/disabled after ntpd 4.2.7p26 (`disable monitor`) — modern boxes won't answer it, but readvar usually still does.
- UDP: no response ≠ closed. Rate-limiting (`limited`/KoD) can swallow probes; retry slowly.
- Never fire the monlist probe at hosts you don't own — you become the reflection source.

## Sources
- HackTricks `123-udp-pentesting-ntp`; CVE-2013-5211 advisories; ntpq / nmap `ntp-info`/`ntp-monlist` docs; aranum `enum-ntp.sh` header.

NTP answers the mode-6 `readvar` query if the daemon is alive and listening on 123 — the dispatcher writes that liveness line before checking for the monlist amplification surface.

<!-- rev10:capabilities:start -->
<!-- synced from enum-ntp.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--ntp`
- `--port`
- `--targets`
- `--timeout`

### External tools used

`host`, `nmap`, `python3`

### CVEs / KB references

- [CVE-2013-5211](https://nvd.nist.gov/vuln/detail/CVE-2013-5211)

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.27)

**Kind:** REAL-DAEMON — the v8 sweep brings up a real upstream daemon on an internal Docker network and runs `enum-ntp.sh` against its real IP, exactly as it would run against a live engagement target.

**Image:** `cturra/ntp:latest`

**Wire-protocol surface:** cturra/ntp serves chronyd on 123/udp.

**Live run (13DEC2026 UTC):** verdict `LIVE-REAL-FINDING`, dispatcher rc=`0`, duration `0.01s`, container IP `172.22.0.2`.

The dispatcher produced evidence against the real daemon — the enumeration logic exercised the real wire protocol and parsed a real response, not a captured-response substitute.

<!-- v8_validation:end -->

