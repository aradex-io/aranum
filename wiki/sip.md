---
service: sip
title: SIP / VoIP
ports: 5060, 5061
aliases: sip, sip-tls
---

# SIP / VoIP — quick wins

**When you see it:** 5060/tcp or /udp (SIP) or 5061 (SIP-TLS) → a VoIP server (Asterisk,
FreePBX, Cisco CUCM, Avaya). The quick wins are extension (user) enumeration and password
guessing — a valid extension + weak secret lets you register a rogue endpoint and place calls
(toll fraud) or intercept.

> Authorized testing only. The dispatcher is **not** read-only — it always runs the active
> `sip-enum-users` NSE pass (see `aranum helpers` below), so the first run against a target
> already touches the PBX extension space. Extension enumeration and REGISTER attempts
> (marked ✏️) generate real signalling against the PBX — confirm scope; brute-forcing can lock
> extensions or flood CDRs.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-sip.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-sip.sh` (manual-only: false; opt-in gate required: false).
- Default ports (from wiki frontmatter): `5060, 5061`.
- No `ENUM_*` environment gate variables in the dispatcher source — `OUT` and credential vars (`ENUM_USER`, `ENUM_PASS`, `ENUM_HASH`) are the only inputs.

### Tool chain

The dispatcher invokes the following external tool families (from `aranumtoolkit/network/dispatchers.json`):
- `nmap`
- `openssl`

### Phase catalog

- **1 / discovery** — SIP reachability
- **2 / enumeration** — Methods/user-enum evidence checks

### Risk & scope

- Tags: `voice`, `telephony`.
- Priority base: `560`.
- Next action: Review SIP methods and vendor fingerprint

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- v5 real-network sweep (v0.36.23): **HONEST-SKIP**
- v6 real-network sweep (v0.36.24): **LIVE-REAL-FINDING** against `kamailio/kamailio-ci:5.5.2-alpine` at `172.22.0.2` (rc=0) — kamailio/kamailio-ci:5.5.2-alpine serves a real kamailio 5.5 SIP server on 5060/udp. The dispatcher's REGISTER / OPTIONS probes land on a live SIP registrar.

<!-- v36_25_ref_end -->

## Triage (dispatcher — active, but minimum-noise)
```sh
nmap -sU -sT -p 5060,5061 --script sip-methods H                 # methods + vendor (read-only)
nmap -sU -sT -p 5060,5061 --script sip-methods,sip-enum-users H  # what the dispatcher runs — ACTIVE
svmap H                                                           # SIPVicious: identify SIP devices
sudo sipvicious_svmap H                                           # (newer package name)
```

## Quick wins

### Vendor fingerprint + allowed methods
```sh
nmap -sU -p 5060 --script sip-methods H
```
*Why:* the `Server:`/`User-Agent:` header and OPTIONS response fingerprint the PBX (Asterisk,
FreePBX, CUCM, Avaya) → maps to product default extensions and known CVEs; the allowed methods
tell you whether REGISTER/INVITE are open.

### Extension (user) enumeration ✏️
```sh
# Dispatcher-aligned default — four-digit REGISTER sweep (matches _hints.txt):
svwar -m REGISTER -e 100-9999 H
# Narrower INVITE three-digit sweep (older guidance — noisier per-extension, lower range):
svwar -m INVITE -e 100-999 H
# nmap equivalent (already run by the dispatcher — rerun with explicit padding for 4-digit):
nmap -sU -p 5060 --script sip-enum-users --script-args 'sip-enum-users.padding=4' H
```
*Why:* the server responds differently (401/407 vs 404) for existing vs non-existent
extensions — enumerate the valid extension numbers before password-guessing. REGISTER is
usually quieter per extension than INVITE because it does not try to establish a call leg;
the dispatcher's `_hints.txt` recommends the four-digit REGISTER sweep because most
Asterisk/FreePBX/CUCM default plans live in 1000-9999, not 100-999.

**After this step — the decision gate**: open `$OUT/<ip>/sip_<port>.txt`. If `Potential
Users:` lists any extensions, work those first (one cred-spray per discovered extension).
If the dispatcher produced no users but REGISTER is authorized, run the 100-9999 sweep
above, then revisit vendor-specific management pivots (FreePBX web admin on HTTP/443, CUCM
on 8443/tcp — cross-reference HTTP targets).

### Extension password guess ✏️
```sh
svcrack -u EXTENSION -d /usr/share/wordlists/rockyou.txt H
```
*Why:* a cracked extension secret lets you REGISTER as that endpoint → place outbound calls
(toll fraud), receive its calls, or pivot into the internal dial plan. Asterisk/FreePBX
extensions with the number as the secret are common.

## aranum helpers
- `aranumtoolkit/network/enum-sip.sh` — dispatcher. One nmap pass plus an optional svmap
  pass per target:
  - **nmap** — `nmap -sU -sT -p <port> --script sip-methods,sip-enum-users
    --script-timeout 60`. Runs both UDP and TCP legs, saves the full report to
    `$OUT/<ip>/sip_<port>.txt`. `sip-enum-users` is active — a dispatcher run touches the
    extension space whether or not the operator asks.
  - **vendor fingerprint** — greps `Server:` / `User-Agent:` headers in the nmap output
    for Asterisk, FreePBX, Cisco CUCM, Avaya, Polycom. SIP confirmation is a separate
    predicate: `SIP/x.y` protocol version, `Supported methods:`, or `Potential Users:`
    must appear or no hit is emitted.
  - **svmap (optional)** — if the `svmap` binary is present on PATH, runs it with a
    30-second timeout and writes `$OUT/<ip>/svmap_<port>.txt` (stdout+stderr merged).
    This fingerprints additional SIP devices on the same host/subnet.
  - **follow-ups file** — `$OUT/_hints.txt` is written once per campaign and lists SIP
    NOTIFY/INVITE injection, Asterisk/FreePBX default creds, FreePBX web admin pivot,
    CUCM 8443 pivot, and the "cleartext credentials over plain SIP" flag.
  - External tools the dispatcher actually calls: `nmap` (always) and `svmap` (optional,
    best-effort). The capability block below lists `openssl` — that is only referenced
    in follow-up text inside `_hints.txt`; the dispatcher itself never executes openssl.
  - The `--port` and `--timeout` flags parsed by the common arg parser do not override
    the hard-coded `--script-timeout 60` (nmap) or `timeout 30` (svmap).

nmap drives the whole SIP OPTIONS/REGISTER probe path — if nmap is not installed the dispatcher skips with a dependency-aborted line.


## Gotchas
- SIP runs on BOTH UDP and TCP 5060 — the dispatcher scans `-sU -sT`; a UDP-only probe can miss a TCP-only PBX and vice versa.
- Extension enumeration is noisy and hits the PBX's auth log / CDR — coordinate, and prefer OPTIONS/`sip-enum-users` over an INVITE war-dial where possible. Remember that the dispatcher **already ran** `sip-enum-users` on its first pass; a second manual run is additive noise, not independent evidence.
- FreePBX/Asterisk `allowguest=yes` lets unauthenticated INVITEs place calls — test for anonymous calling before bothering with cracking.
- 5061 is TLS — use `sip-methods` over TCP/TLS or an `openssl s_client` wrap; SIPVicious targets UDP by default. The dispatcher does not wrap TLS natively on 5061; manual `openssl s_client -connect <ip>:5061` is the operator's job.
- SIP without TLS = cleartext credentials — follow up on any USER/PASS exchanges in captured traffic (see `_hints.txt`).

## Sources
- SIPVicious (`svmap`/`svwar`/`svcrack`) docs; nmap `sip-*` NSE; HackTricks `5060-pentesting-sip`; Asterisk/FreePBX security guides.

<!-- rev10:capabilities:start -->
<!-- synced from enum-sip.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--port`
- `--targets`
- `--timeout`

### External tools used

`nmap`, `openssl`

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.27)

**Kind:** REAL-DAEMON — the v8 sweep brings up a real upstream daemon on an internal Docker network and runs `enum-sip.sh` against its real IP, exactly as it would run against a live engagement target.

**Image:** `kamailio/kamailio-ci:5.5.2-alpine`

**Wire-protocol surface:** kamailio/kamailio-ci serves SIP on 5060/udp (v6 pattern retained).

**Live run (13DEC2026 UTC):** verdict `LIVE-REAL-FINDING`, dispatcher rc=`0`, duration `0.06s`, container IP `172.22.0.2`.

The dispatcher produced evidence against the real daemon — the enumeration logic exercised the real wire protocol and parsed a real response, not a captured-response substitute.

<!-- v8_validation:end -->

