---
service: radius
title: RADIUS
ports: 1812, 1813, 1645, 1646
aliases: radius, radacct
---

# RADIUS — quick wins

**When you see it:** UDP 1812 (auth) / 1813 (accounting) — or the legacy pair 1645 (auth) /
1646 (accounting) still common on older IOS / NPS installs — backing VPN / 802.1X / admin
logins on NPS, FreeRADIUS, ISE. The 2024 **BlastRADIUS** flaw (CVE-2024-3596) lets an
on-path attacker forge an Access-Accept when the server doesn't enforce Message-Authenticator.
This is an **opt-in / aggressive** surface in aranum (env-gated via `ENUM_RUN_RADIUS=1`, or
through `auto-enum.sh --radius` / `--aggressive`) because probes can trip NAS lockout
policies.

The dispatcher sends an RFC 2865 Code 1 (Access-Request) to every supplied port — so
targeting 1813/1646 does **not** test the accounting service (which expects Code 4
Accounting-Request); it just sends auth packets at the accounting port, which most servers
drop silently. Pass auth ports explicitly in your targets file (`H:1812`, `H:1645`).

> Authorized testing only. Access-Request probes can interact with account-lockout policy —
> confirm the probe username matches no real account. BlastRADIUS exploitation (marked ✏️)
> needs an on-path position + nonce grinding and is well beyond the read-side check.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-radius.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-radius.sh` (manual-only: false; opt-in gate required: true).
- Default ports (from wiki frontmatter): `1812, 1813, 1645, 1646`.
- Environment gates grepped from the dispatcher source:
  - `ENUM_RUN_RADIUS`

### Tool chain

`aranumtoolkit/network/dispatchers.json` records no external tool family for this dispatcher — it executes using only stdlib / kernel facilities (raw sockets, `/dev/tcp`, or a shelled builtin) and does not require a third-party binary on the operator's host.

### Phase catalog

- **1 / operator-gated** — RADIUS probe requires explicit opt-in

### Risk & scope

- Risk level: **aggressive-gated**.
- Tags: `auth`, `udp`, `gated`.
- Priority base: `500`.
- Next action: Enable --radius only after lockout policy review

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- v17 real-daemon sweep (v0.36.17): REAL-DAEMON-CLEAN.

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
# Sweep the modern + legacy auth/acct pairs:
nmap -sU -p 1812,1813,1645,1646 H                    # confirm RADIUS ports respond

# stdlib Access-Request probe — pass the AUTH port in the targets file
# (e.g. "10.0.0.5:1812"); the dispatcher extracts the port and sends Code 1
# to it directly. Not the accounting port.
ENUM_RUN_RADIUS=1 bash aranumtoolkit/network/enum-radius.sh --targets t.txt --output /tmp/r
```

## Quick wins

### BlastRADIUS precondition check — CVE-2024-3596
```sh
# aranum enum-radius sends a second Access-Request carrying a deliberately-wrong
# Message-Authenticator (RFC 2869 attr 80 = 16 zero bytes). Any reply means the
# server did NOT silently drop a packet with an invalid MA — i.e. request-side
# enforcement is absent and the BlastRADIUS precondition is met.
```
*Why:* BlastRADIUS abuses RADIUS's MD5-based Response Authenticator: if the server accepts
requests/replies **without** a Message-Authenticator attribute, an on-path attacker can craft
an MD5 chosen-prefix collision to turn an Access-Reject into an Access-Accept. The read-side
check only confirms the precondition (enforcement off) — not a live forge, and **silence on
the invalid-MA probe is inconclusive**: it can mean the server enforces MA, that the packet
was filtered or lost, or that the dispatcher caught a transient error. The dispatcher only
emits the precondition finding on a reply; it writes nothing on silence.

### Shared-secret confirmation / offline crack
```sh
# capture a request/response pair on-path, then crack the shared secret offline:
# (the Response Authenticator = MD5(Code|ID|Length|ReqAuth|Attrs|Secret))
```
*Why:* many RADIUS deployments reuse a weak shared secret across NAS clients; a captured
auth exchange lets you brute the secret offline, after which you can inject/spoof RADIUS
freely. Requires a captured pair (sniff or MITM).

### Access-Request probe (reachability + CRITICAL code=2 branch)
```sh
# use the gated dispatcher — a benign non-existent username avoids lockout:
ENUM_RUN_RADIUS=1 bash aranumtoolkit/network/enum-radius.sh --targets t.txt --output /tmp/r
```
*Why:* any UDP datagram of at least one byte back from the probe port means **something** is
there and willing to respond — the dispatcher deliberately does **not** validate the response
code, identifier, length, or Response Authenticator, so treat a hit as "RADIUS-ish service
reached", not "confirmed compliant RADIUS". The result-to-action step hangs off the first
response byte (Code):

- **Code 2 (Access-Accept) on `aratool-probe` / garbage password → CRITICAL**: either the
  server allows anonymous auth, the NAS shared-secret is empty, or a policy permits unknown
  users. Pivot immediately to a real-account probe to characterise the exposure. The
  dispatcher emits this as `CRITICAL: RADIUS Access-Accept to bogus credential`.
- **Code 3 (Access-Reject)**: expected baseline; good signal that the server is RFC-speaking
  and policy-rejecting unknown users.
- **Code 11 (Access-Challenge)**: EAP / tunnelled protocol in play; BlastRADIUS does not
  apply the same way. Treat the server as EAP-only until proven otherwise.
- **No reply at all**: filtered, dropped, wrong port (e.g. you hit 1813/1646 by mistake), or
  a real `silent-discard` for a bad shared-secret. Inconclusive.

The raw first-probe bytes are saved to `radius_response_<port>.bin` so you can decode
attributes offline (hexdump / pyrad) when the byte-0 classification is not enough.

## aranum helpers
- `aranumtoolkit/network/enum-radius.sh` — **opt-in** dispatcher (env gate
  `ENUM_RUN_RADIUS=1`). The direct invocation takes `--targets` / `--output`; the
  `--radius` / `--aggressive` flags are consumed by the `auto-enum.sh` wrapper, which sets
  the env var for you. Two stdlib UDP probes per target — python3 only, **no scapy** — a
  standard Code 1 Access-Request, then, if the first responded, a second Access-Request with
  a deliberately-wrong Message-Authenticator for the BlastRADIUS (CVE-2024-3596) precondition
  check.

A RADIUS server that returns any valid Access-Reject / Access-Challenge / Access-Accept response is marked as reachable — the dispatcher treats any protocol-correct reply as a liveness hit, which in turn gates the BlastRADIUS precondition line.


## Gotchas
- Probes may count against NAS-side lockout — always use a username you've confirmed does **not** exist (`aratool-probe` in the dispatcher is designed for this).
- UDP: no response can mean filtered, dropped, or "silently discarded because the shared secret is wrong" — absence isn't a clean signal.
- BlastRADIUS does **not** affect EAP-based flows (802.1X with EAP) the same way — it targets non-EAP RADIUS (PAP/CHAP over the NAS).
- Full exploitation needs an on-path position between NAS and RADIUS server plus a fast chosen-prefix MD5 collision — the aranum check is precondition-only by design.

## Sources
- CVE-2024-3596 (BlastRADIUS) advisory + blastradius.fail; RFC 2865/2866; FreeRADIUS Message-Authenticator hardening notes; aranum §9 safety stance.

The detected RADIUS vendor (FreeRADIUS, Microsoft NPS, Cisco ISE, Aruba ClearPass) is identified from the Access-Challenge response and the dispatcher writes it as a product fingerprint line — the platform choice drives which EAP methods are negotiable.

<!-- rev10:capabilities:start -->
<!-- synced from enum-radius.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--output`
- `--port`
- `--radius`
- `--targets`
- `--timeout`
- `--write`

### External tools used

`python3`, `scapy`

### CVEs / KB references

- [CVE-2024-3596](https://nvd.nist.gov/vuln/detail/CVE-2024-3596)

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.27)

**Kind:** REAL-DAEMON — the v8 sweep brings up a real upstream daemon on an internal Docker network and runs `enum-radius.sh` against its real IP, exactly as it would run against a live engagement target.

**Image:** `freeradius/freeradius-server:latest`

**Wire-protocol surface:** freeradius/freeradius-server:latest serves RADIUS on 1812/udp with its default config. The :3.2 floating tag is unpublished on Docker Hub; :latest tracks the 3.2.x LTS series and runs on this host.

**Live run (13DEC2026 UTC):** verdict `LIVE-REAL-FINDING`, dispatcher rc=`0`, duration `0.01s`, container IP `172.22.0.2`.

The dispatcher produced evidence against the real daemon — the enumeration logic exercised the real wire protocol and parsed a real response, not a captured-response substitute.

<!-- v8_validation:end -->

