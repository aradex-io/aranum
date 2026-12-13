---
service: mdns
title: mDNS / DNS-SD
ports: 5353/udp
aliases: dns-sd, bonjour, zeroconf, avahi
---

# mDNS / DNS-SD — quick wins

**When you see it:** 5353/udp answers a DNS-SD PTR query for `_services._dns-sd._udp.local` →
the host echoes back advertised service *types*. That alone does not give you the hostname,
port, model, or software version — those come from follow-up PTR→SRV→A/TXT resolution, which
the aranum helper does **not** do. Still high-value internal recon with no auth; just treat
the helper's list as a starting catalog, not a finished one.

> Authorized testing only. Commands assume you have written authorization for the
> target. Read-only triage first; anything that writes/changes state is marked ✏️.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-mdns.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-mdns.sh` (manual-only: false; opt-in gate required: false).
- Default ports (from wiki frontmatter): `5353/udp`.
- No `ENUM_*` environment gate variables in the dispatcher source — `OUT` and credential vars (`ENUM_USER`, `ENUM_PASS`, `ENUM_HASH`) are the only inputs.

### Tool chain

The dispatcher invokes the following external tool families (from `aranumtoolkit/network/dispatchers.json`):
- `nmap`
- `ssh`

### Phase catalog

- **1 / discovery** — DNS-SD service catalog query

### Risk & scope

- Tags: `udp`, `discovery`, `zeroconf`.
- Priority base: `640`.
- Next action: Resolve advertised service types to host:port

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- v18 mock-listener sweep (v0.36.18): MOCK-REACHED-CLEAN.
- v19 mock-listener sweep v2 (v0.36.19): MOCK-REACHED-CLEAN.

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
nmap -sU -p5353 --script dns-service-discovery H     # service catalog + records
avahi-browse -art                                     # on-subnet: browse everything, resolve
dns-sd -B _services._dns-sd._udp local.               # macOS: list advertised service types
```

## Quick wins

### Service-catalog enumeration
```sh
nmap -sU -p5353 --script dns-service-discovery H
```
*Why:* the `_services._dns-sd._udp.local` PTR returns every service type the host advertises —
`_ssh`, `_sftp-ssh`, `_smb`, `_afpovertcp`, `_airplay`, `_ipp`/`_printer`, `_http`, `_workstation` —
a free map of what else to hit on the box.

### Resolve to host + port (PTR → SRV → A)
```sh
dns-sd -B _ssh._tcp local.                            # macOS: browse the type to learn INSTANCE names first
avahi-browse -rt _ssh._tcp                            # Linux alternative: browse + resolve in one shot
avahi-resolve -n HOSTNAME.local                       # advertised name → IP
dns-sd -L "INSTANCE" _ssh._tcp local.                 # instance → host:port + TXT (needs an INSTANCE from -B)
```
*Why:* chasing each advertised service down to SRV/A gives the real hostname, port, and TXT metadata
(model, versions) — often the internal name that DNS won't tell you. The `-L` form **requires**
an instance name — browse the type with `-B` or `avahi-browse -rt` first; the aranum helper does
not surface instances.

## aranum helpers
- `aranumtoolkit/network/enum-mdns.sh` — dispatcher. Sends **one** unicast DNS-SD PTR query for `_services._dns-sd._udp.local` to each target via a stdlib `AF_INET` socket (3 s timeout, IPv4-only — no `-6` fallback and no multicast). On empty Python output, falls back to `nmap --script dns-service-discovery` on the same port with a 30 s outer / 15 s script timeout, writing nmap evidence to a **separate** `mdns_nmap_<port>.txt`. Targets must carry an explicit `IP:port` — there is no built-in default to 5353. Not amplification-gated (single unicast query).

## Gotchas
- mDNS is link-local by design — reachable off-subnet usually means a misconfigured reflector/relay (itself worth noting).
- `avahi-browse`/`dns-sd` need to be on the same L2 segment; the unicast PTR probe works cross-subnet if the host answers.
- UDP silence ≠ closed. Some stacks only answer multicast, not unicast 5353.
- The hit count in the dispatcher's "N advertised service type(s)" line is **approximate**. The parser extracts printable byte runs that contain `_` or `local` from the full response, without parsing DNS names or joining labels, so echoed query labels (`_services`, `_dns-sd`, `_udp`, `local`) can be counted as separate "services". Treat the number as an upper bound and sort it out by eye in `mdns_<port>.txt`.
- The nmap fallback is operationally silent. Its findings land in `mdns_nmap_<port>.txt`; the hit-detection step only reads the Python output file. If the Python probe got nothing but nmap *did*, no finding fires — always inspect the nmap file by hand when the dispatcher looks quiet.
- The dispatcher is IPv4-only. For IPv6-only mDNS responders, run `avahi-browse -art` or `dig @ff02::fb -p 5353` by hand.
- Targets must be written as `IP:port` (e.g. `192.168.1.10:5353`); a bare IP leaves the port empty and the probe silently no-ops on that line.

## Sources
- HackTricks `5353-udp-multicast-dns-mdns`; nmap `dns-service-discovery` docs; avahi-browse / dns-sd man pages; aranum `enum-mdns.sh` header.

<!-- rev10:capabilities:start -->
<!-- synced from enum-mdns.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--port`
- `--targets`
- `--timeout`

### External tools used

`host`, `nmap`, `python3`

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.27)

**Kind:** REAL-DAEMON — the v8 sweep brings up a real upstream daemon on an internal Docker network and runs `enum-mdns.sh` against its real IP, exactly as it would run against a live engagement target.

**Image:** `aranum-v8-mdns:lab`

**Wire-protocol surface:** REAL-DAEMON — Debian bookworm + the upstream avahi-daemon 0.8 package. Joins the mDNS multicast group on eth0, registers a real _http._tcp service record, and answers real mDNS queries on 5353/udp. The dispatcher reads real DNS-over-mDNS bytes from the real avahi daemon.

**Live run (13DEC2026 UTC):** verdict `LIVE-REAL-FINDING`, dispatcher rc=`0`, duration `0.09s`, container IP `172.22.0.2`.

The dispatcher produced evidence against the real daemon — the enumeration logic exercised the real wire protocol and parsed a real response, not a captured-response substitute.

<!-- v8_validation:end -->

