---
service: voisus
title: ASTi Voisus (simulation comms) — LAB-UNTESTED
ports: 4000, 4040, 4443
aliases: asti, voisus-admin
---

# ASTi Voisus — quick wins (LAB-UNTESTED)

**When you see it:** ports 4000 (ACE comms), 4040 (admin HTTP), or 4443 (admin HTTPS)
on an air-gapped simulation range, flight-training lab, or military comms rig. ASTi
Voisus is a proprietary voice-communications platform — detection is primarily by
port + web-UI fingerprint. Expect proprietary ACE framing on 4000.

> **Status:** every finding this dispatcher
> (`aranumtoolkit/network/enum-voisus.sh`) produces is tagged `[LAB-UNTESTED]`.
> The port signatures are documented but the aranum operator has not yet validated
> against a live ASTi target. Treat findings as *presumptive* until a real lab run
> confirms behavior.

## Triage (read-only)
```sh
# Admin web UI — look for "Voisus" / "ASTi" page title and brand assets
curl -sk --max-time 5 "https://H:4443/" | head -20
curl -sk --max-time 5 "http://H:4040/" | head -20

# Common unauth API endpoints (proprietary — may return 404 on different builds)
curl -sk --max-time 5 "https://H:4443/api/v1/status"
curl -sk --max-time 5 "https://H:4443/version"

# Port 4000 — opaque banner only (do NOT attempt ACE handshake blind)
nc -w 3 H 4000 < /dev/null | xxd | head
```

## Quick wins

### Admin web UI exposed to non-admin networks
*Why:* ASTi deployments assume the admin LAN is physically isolated. If the admin UI
is reachable from the general-purpose user VLAN or (worse) the internet, that alone is
a finding regardless of version. Record IP + port + page title; do not attempt
authentication without engagement sign-off.

### Unauthenticated /api/v1/status
```sh
# Some builds answer /api/v1/status without authentication. Parse JSON keys
# "version", "hostname", "licensed_capacity" for inventory evidence.
```
*Why:* Voisus licenses are per-channel/per-user; unauth status exposure is both an
information leak and a license-compliance signal.

### Port 4000 — ACE framing
The aranum dispatcher captures the first 64 bytes of the 4000/tcp banner **without**
sending an ACE handshake probe. ACE is a proprietary framed protocol; sending a
malformed frame can disrupt live sim comms, which is unacceptable on a training range.

## Avoid (don't do during triage)
- No credential submission to 4040/4443 unless the engagement covers it.
- No crafted frame to 4000 — treat it as record-only.
- No continuous polling of `/api/v1/status` — simulators run on tight real-time
  budgets and HTTP noise can affect audio quality.
- Confirm engagement scope explicitly before any follow-up: ASTi gear is almost
  always inside a classified or export-controlled perimeter.

<!-- rev10:capabilities:start -->
<!-- synced from enum-voisus.sh @ aranum v0.36.18 on 12DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.18)

### CLI flags

- `--port`
- `--targets`
- `--timeout`

### External tools used

`curl`, `host`, `nc`, `net`

<!-- rev10:capabilities:end -->

<!-- aranum:dispatcher-findings:start -->
## Dispatcher findings (emitted by `enum-voisus.sh`)

This list is auto-generated from the dispatcher source
(`aranumtoolkit/network/enum-voisus.sh`) — every `hit`
and `miss` category the dispatcher can write to `_findings.txt`.

### Finding categories (`hit` calls)

- Voisus admin UI detected: …:// … [LAB-UNTESTED]
- Voisus /api/v1/status returned data without auth: [LAB-UNTESTED — manual confirm]
- Voisus ACE-channel banner at : …… [LAB-UNTESTED]

### Documented non-findings (`miss` calls)

- curl missing — skipping voisus admin probe
- nc missing — skipping voisus ACE probe

<!-- aranum:dispatcher-findings:end -->
