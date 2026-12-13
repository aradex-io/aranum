---
service: ssdp
title: SSDP / UPnP
ports: 1900/udp
aliases: upnp, ssdp-discover
---

# SSDP / UPnP — quick wins

**When you see it:** 1900/udp answers an `M-SEARCH` with `HTTP/1.1 200` + a `LOCATION:` header → the
device advertises its descriptor XML (model/firmware/serial + control URLs). SUBSCRIBE with a spoofed
callback is the **CVE-2020-12695 (CallStranger)** data-exfil / reflected-amplification surface.

> Authorized testing only. Commands assume you have written authorization for the
> target. Read-only triage first; anything that writes/changes state is marked ✏️.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-ssdp.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-ssdp.sh` (manual-only: false; opt-in gate required: true).
- Default ports (from wiki frontmatter): `1900/udp`.
- Environment gates grepped from the dispatcher source:
  - `ENUM_RUN_SSDP`

### Tool chain

The dispatcher invokes the following external tool families (from `aranumtoolkit/network/dispatchers.json`):
- `nmap`

### Phase catalog

- **1 / operator-gated** — SSDP M-SEARCH probe requires explicit opt-in

### Risk & scope

- Risk level: **aggressive-gated**.
- Tags: `udp`, `gated`, `amplification`, `upnp`.
- Priority base: `470`.
- Next action: Enable --ssdp only inside approved non-internet scope

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- v18 mock-listener sweep (v0.36.18): MOCK-REACHED-CLEAN.
- v19 mock-listener sweep v2 (v0.36.19): MOCK-REACHED-CLEAN.

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
nmap -sU -p1900 --script upnp-info H         # device/service inventory + LOCATION
# raw unicast M-SEARCH:
printf 'M-SEARCH * HTTP/1.1\r\nHOST: H:1900\r\nMAN: "ssdp:discover"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n' | nc -u -w3 H 1900
```

## Quick wins

### M-SEARCH → LOCATION descriptor
```sh
# from the M-SEARCH reply, fetch each LOCATION URL:
curl -s http://H:PORT/rootDesc.xml            # path comes from the LOCATION header
```
*Why:* the descriptor XML gives model, firmware, serial, and the presentation/control URLs — device
fingerprint plus the SOAP endpoints you'd drive next. The descriptor itself is
unauthenticated, but what the dispatcher captures is only the `LOCATION` header — it
does **not** fetch the descriptor body and it does **not** test authentication on the
downstream SOAP/eventing endpoints, so treat follow-up SOAP calls as separate tests.

### Map the control/SUBSCRIBE surface (CallStranger — CVE-2020-12695)
```sh
nmap -sU -p1900 --script upnp-info H          # lists services + eventSubURL / controlURL
```
*Why:* an eventing endpoint that honors a caller-supplied `Callback` header lets an attacker exfil data
or reflect/amplify traffic (CallStranger). Enumerate the control URLs; do **not** launch amplification
at third parties.

## aranum helpers
- `aranumtoolkit/network/enum-ssdp.sh` — sends one unicast `M-SEARCH ST: ssdp:all`
  from a Python `AF_INET` (IPv4-only) socket with a 3-second timeout, writes raw
  unicast replies to `ssdp_<port>.txt`, and extracts only `LOCATION` lines into
  `_hints.txt`. When `ssdp_<port>.txt` is **empty**, the dispatcher falls back to
  `nmap --script upnp-info,broadcast-upnp-info -sU -p <port>` into
  `ssdp_nmap_<port>.txt` — a broader discovery than the "upnp-info fallback" phrase
  implied. Fallback output is written but **not** post-processed; its hits are
  invisible to `_hints.txt` and must be reviewed manually. Also note that the
  generic `_hints.txt` footer is appended unconditionally, so finding it in the
  output alone is **not** evidence that SSDP responded.
  **AGGRESSIVE / opt-in:** gated behind `ENUM_RUN_SSDP=1` (or `auto-enum.sh --ssdp`) because SSDP is a reflection vector.

A chatty SSDP responder leaks the UPnP device-and-service inventory of the broadcast domain with no credentials needed — the exposed firmware version and friendly-name are what make an SSDP listener informative beyond bare reachability.


## Gotchas
- 1900 is a broadcast/multicast protocol — off-subnet reachability usually means a misconfigured reflector/relay.
- UDP silence ≠ closed; some devices only answer multicast M-SEARCH, not unicast.
- The interesting data is behind the `LOCATION` URL (often a high TCP port), not on 1900 itself.
- The primary unicast probe is **IPv4-only** (`AF_INET` socket); IPv6-only SSDP
  endpoints will only show up via the nmap fallback, if at all.
- The capabilities block lists `responder`, but the dispatcher never invokes it —
  only `python3` and `nmap` are actually called. `--ssdp` is a flag of
  `auto-enum.sh`, not of this dispatcher, and `--timeout` does not override the
  dispatcher's hard-coded 3-second socket, 30-second process, and 15-second NSE
  timeouts.

## Sources
- HackTricks `1900-udp-pentesting-upnp`; CVE-2020-12695 (CallStranger) advisory; nmap `upnp-info` docs; aranum `enum-ssdp.sh` header.

<!-- rev10:capabilities:start -->
<!-- synced from enum-ssdp.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--port`
- `--ssdp`
- `--targets`
- `--timeout`

### External tools used

`nmap`, `python3`, `responder`

### CVEs / KB references

- [CVE-2020-12695](https://nvd.nist.gov/vuln/detail/CVE-2020-12695)

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.31)

**Kind:** REAL-DAEMON — the v8 sweep brings up a real upstream daemon on an internal Docker network and runs `enum-ssdp.sh` against its real IP, exactly as it would run against a live engagement target.

**Image:** `aranum-v8-ssdp:lab`

**Wire-protocol surface:** REAL-DAEMON — Debian bookworm + the upstream minissdpd daemon package, auto-detecting the container's interface. Answers real SSDP M-SEARCH requests on 1900/udp; the dispatcher reads real UPnP/1.1 reply bytes from the real minissdpd binary.

**Live run (13DEC2026 UTC):** verdict `LIVE-REAL-FINDING`, dispatcher rc=`0`, duration `0.01s`, container IP `172.22.0.2`.

The dispatcher produced evidence against the real daemon — the enumeration logic exercised the real wire protocol and parsed a real response, not a captured-response substitute.

<!-- v8_validation:end -->

