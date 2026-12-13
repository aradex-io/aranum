---
service: telnet
title: Telnet
ports: 23
aliases: telnetd
---

# Telnet — quick wins

**When you see it:** 23/tcp open — almost always a network device (Cisco router/switch,
HP iLO, Juniper, Ubiquiti AP, DD-WRT) or legacy embedded system. Every byte including
credentials transits in cleartext.

> Authorized testing only. Triage is read-only. Telnet is inherently thin on novel
> attack surface: the wins here are cleartext capture, default credentials, and known
> IoT backdoors — not code-execution exploits.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-telnet.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-telnet.sh` (manual-only: false; opt-in gate required: false).
- Default ports (from wiki frontmatter): `23`.
- No `ENUM_*` environment gate variables in the dispatcher source — `OUT` and credential vars (`ENUM_USER`, `ENUM_PASS`, `ENUM_HASH`) are the only inputs.

### Tool chain

The dispatcher invokes the following external tool families (from `aranumtoolkit/network/dispatchers.json`):
- `nmap`
- `ssh`

### Phase catalog

- **1 / discovery** — Telnet banner/device detection
- **2 / enumeration** — Device-family fingerprinting

### Risk & scope

- Tags: `legacy`, `network-device`.
- Priority base: `520`.
- Next action: Review device family and plaintext-auth exposure

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- No real-daemon or mock-listener sweep row for this dispatcher in v17–v19 or v5/v6. See `aranumtoolkit/network/dispatcher_validation.json` for the cumulative registry snapshot.

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
nc -nv H 23                                        # banner — reveals device/OS/version
nmap -Pn -p23 --script telnet-encryption,telnet-ntlm-info,banner H
```

## Quick wins

> **Decision step first.** Before any spray or credential test, inspect the
> dispatcher's per-IP outputs: `banner_<port>.txt` (raw `nc` capture) and
> `telnet_<port>.txt` (nmap NSE output) confirm a real telnetd (via an nmap
> `telnet` fingerprint or raw `0xFF 0xFB/FC/FD/FE` IAC bytes in the banner),
> and the `Telnet device:` hit lines plus `_hints.txt` name the matching
> default-credential pair. The dispatcher **does not** spray credentials or
> auth to the target — it enumerates. Any login attempt below is operator-run
> and must be authorized.

### Cleartext credential capture (on-path)
```sh
tcpdump -i ETH -A -nn 'tcp port 23 and host H'
```
*Why:* Telnet sends credentials and all session data as plaintext. On a shared segment or
after ARP spoofing, a single `tcpdump` captures the username and password typed by any
user logging into H. No interaction with the target required.

### Default credentials — manual, one pair at a time
Vendor shortlist written by the dispatcher into `_hints.txt` (confirm authorization
before each attempt, and lock out risk is real on IOS/JunOS):

| Device family (banner) | Default pair(s) |
|---|---|
| Cisco IOS | `cisco/cisco`, `admin/admin`, `admin/<blank>`, `enable/<blank>` — **not** `enable/enable` |
| HP iLO / Integrated Lights-Out | `Administrator/<8-char random printed on rear label>` |
| Brother printers | `admin/<blank>` (no password required by default) |
| Dell iDRAC | `root/calvin` |
| Juniper (JunOS) | `root/<blank>` on initial setup; `admin/admin` on some appliances |
| Ubiquiti (AirOS / EdgeOS / UniFi) | `ubnt/ubnt` |
| DD-WRT / OpenWRT / Tomato | `root/admin`, `admin/admin` |

```sh
telnet H           # try one credential pair manually from the hit above
```

Hydra / Metasploit sweeps are **not** part of aranum enum — if engagement scope permits a
Telnet credential sweep, treat it as a separate, authorized step and use rate limiting:

```sh
hydra -L USERS_FILE -P WORDLIST -t 1 -W 3 -f telnet://H   # sweep is NOT aranum-driven
```

*Why:* the dispatcher's device-family hits narrow the credential matrix to one or two
authorized attempts per host, which almost always succeed on cleartext embedded Telnet.
Automated spray is a separate, operator-owned activity.

### NTLM banner — Windows telnet service
```sh
nmap -Pn -p23 --script telnet-ntlm-info H
```
*Why:* Windows Telnet Server leaks domain, hostname, and OS version in the NTLM
negotiation banner — useful for AD scoping without authenticating.

## aranum helpers
- `aranumtoolkit/network/enum-telnet.sh` — `nc` banner grab (**mandatory**;
  dispatcher aborts the whole run if `nc` is not installed) and an optional
  nmap pass that runs the `telnet-encryption`, `telnet-ntlm-info` and `banner`
  NSE scripts. Port comes from each target entry (`ip:port`); probe
  timeouts are hard-coded (`nc -w 4` with `timeout 6` wrapper; nmap
  `--script-timeout 30`). `--port` and `--timeout` are **not** consumed; the
  common `--targets` and `--output` flags are required by the shared arg
  parser.

  The acceptance rule it describes as a "service-fingerprint guard" is a
  two-arm check: the probe is accepted if either (a) the nmap output has an
  `^[0-9]+/tcp open telnet` line, **or** (b) the raw `nc` capture contains an
  IAC byte sequence `0xFF` followed by `0xFB..0xFE`. Because the dispatcher
  invokes nmap **without** `-sV`, the `telnet` token on the nmap line is a
  port-name lookup (from `/usr/share/nmap/nmap-services`) rather than a
  service fingerprint — anything bound on 23 that is not detected by nmap
  version-scan can still clear arm (a). Arm (b) is the stronger signal, and
  a hit with only arm (a) deserves manual banner inspection.
- `standalones/creds/default-creds.json` — vendor default credential pairs;
  operator-owned; aranum does not feed them into any dispatcher.

## Gotchas
- Telnet on port 23 is frequently a honeypot on modern internet-facing infrastructure;
  confirm the service is real before spending time on cred spray.
- `telnet-encryption` NSE returning "Telnet encryption NOT supported" is the expected
  finding — it confirms cleartext; it does not indicate a bypass.
- Some embedded firmware uses a proprietary banner with Telnet only as a transport;
  IAC option-negotiation bytes at session start confirm it is real telnetd. The
  dispatcher's (a)-only acceptance (nmap `open telnet` line with no IAC bytes
  captured by `nc`) does not rule out a non-Telnet service — read `banner_<port>.txt`
  before trusting the hit.
- No write-gate flags here: the dispatcher never writes to the target. Any Telnet
  credential test is an operator-initiated step — treat it as ✏️ under the engagement
  rules, not as part of aranum enumeration.
- The capabilities block lists `--port` and `--timeout`, but the dispatcher does not read
  either — port comes from the target entry and timeouts are hard-coded. `--output` is
  required even though the block does not list it.
- Windows Telnet Server (IIS 6+ era) exposes NTLM domain/hostname/OS data via the
  `telnet-ntlm-info` NSE script — useful AD recon even on an authenticated Telnet.

## Sources
- HackTricks `23-pentesting-telnet`; Hackviser Telnet; Hacking Articles "Penetration
  Testing on Telnet (Port 23)"; enum-telnet.sh inline comments (device family list).

A Telnet IAC DO/DONT exchange confirms the daemon is alive and listening — the dispatcher writes the liveness line when the server answers the negotiation, which is a prerequisite for the banner-grab and credential leg.

<!-- rev10:capabilities:start -->
<!-- synced from enum-telnet.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--port`
- `--targets`
- `--timeout`

### External tools used

`nc`, `nmap`

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.27)

**Kind:** REAL-DAEMON — the v8 sweep brings up a real upstream daemon on an internal Docker network and runs `enum-telnet.sh` against its real IP, exactly as it would run against a live engagement target.

**Image:** `aranum-v8-telnet:lab`

**Wire-protocol surface:** REAL-DAEMON — Debian bookworm + the upstream busybox-static telnetd daemon package, running in foreground on 23/tcp. Handles real RFC 854 IAC option negotiation (IAC DO ECHO, IAC DO NAWS, IAC WILL ECHO, IAC WILL SGA) and emits a real Debian GNU/Linux issue banner. The dispatcher reads real telnet protocol bytes from the real busybox telnetd implementation.

**Live run (13DEC2026 UTC):** verdict `LIVE-REAL-FINDING`, dispatcher rc=`0`, duration `5.51s`, container IP `172.22.0.2`.

The dispatcher produced evidence against the real daemon — the enumeration logic exercised the real wire protocol and parsed a real response, not a captured-response substitute.

<!-- v8_validation:end -->

