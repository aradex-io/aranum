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
port + web-UI fingerprint. The dispatcher also looks for `ASTi`, `Voisus`,
`ACE Studio`, `ace-ui`, or `/voisus` strings in the admin UI body **or** a `Server:` /
`X-Powered-By:` header matching `voisus`/`asti` — not merely page titles.

> **Scope limitation.** `enum-voisus.sh` probes **only** 4000/tcp, 4040/tcp, and
> 4443/tcp. It does **not** probe UDP 10001 (audio mux) or UDP 17500 (DIS-like radio
> simulation traffic); those are mentioned in the dispatcher header as a UDP pattern
> we haven't implemented yet. If you need UDP coverage, run it by hand (and only with
> engagement authorization — any UDP packet to a live radio-sim port may be
> interpreted by the server).

> **Status:** every finding this dispatcher
> (`aranumtoolkit/network/enum-voisus.sh`) produces is tagged `[LAB-UNTESTED]`.
> The port signatures are documented but the aranum operator has not yet validated
> against a live ASTi target. Treat findings as *presumptive* until a real lab run
> confirms behavior.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-voisus.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-voisus.sh` (manual-only: false; opt-in gate required: false).
- Default ports (from wiki frontmatter): `4000, 4040, 4443`.
- No `ENUM_*` environment gate variables in the dispatcher source — `OUT` and credential vars (`ENUM_USER`, `ENUM_PASS`, `ENUM_HASH`) are the only inputs.

### Tool chain

The dispatcher invokes the following external tool families (from `aranumtoolkit/network/dispatchers.json`):
- `curl`
- `samba`

### Phase catalog

- **1 / discovery** — ASTi Voisus admin/API reachability (unauth probe)

### Risk & scope

- Tags: `simulation`, `proprietary`, `lab-untested`.
- Priority base: `480`.
- Next action: Validate against a real ASTi lab; current output is banner-grab only

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- v18 mock-listener sweep (v0.36.18): MOCK-RAN-NO-CONNECT.
- v19 mock-listener sweep v2 (v0.36.19): MOCK-REACHED-CLEAN.

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
# Admin web UI — the dispatcher checks body AND Server/X-Powered-By headers for
# ASTi, Voisus, ACE Studio, ace-ui, or /voisus. Mirror both passes manually:
curl -sSkI --max-time 5 "https://H:4443/"            # headers: Server / X-Powered-By
curl -sk --max-time 5 "https://H:4443/" | head -20
curl -sSkI --max-time 5 "http://H:4040/"
curl -sk --max-time 5 "http://H:4040/" | head -20

# The one API endpoint the dispatcher actually probes:
curl -sk --max-time 5 "https://H:4443/api/v1/status"
# /version is NOT probed by the dispatcher; if you want it, request it yourself:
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

### Unauthenticated /api/v1/status — treat as PROVISIONAL
```sh
# The dispatcher hits this endpoint and matches on these strings in the body:
# voisus | asti | ace | firmware | exercise | net_name.
# BEFORE reporting, do all of:
#   1. Confirm the HTTP status is 200 (not a 302 → login or a 401 challenge).
#   2. Confirm Content-Type is JSON (not HTML with the word "ASTi" inside an
#      error page or branded login — the dispatcher does not check this).
#   3. Correlate with a successful root-page Voisus fingerprint (see previous
#      block) on the same host:port.
curl -sSki --max-time 6 "https://H:4443/api/v1/status"   # headers + body in one go
```
*Why:* `enum-voisus.sh` ignores HTTP status, redirects, auth challenges, and
content type — it only greps the response body for the strings above. A branded
error or login response can trigger the hit, so treat every `/api/v1/status`
match as provisional. The high-value JSON keys for inventory are **`exercise`**,
**`net_name`**, and **`ace_version`** (these tell you which radio net is active
and what firmware is in play); `version`, `hostname`, and `licensed_capacity`
are not what the dispatcher highlights — correlate before claiming a
license-compliance signal.

### Pre-6.x firmware — session tokens in URL query strings
*Why:* The dispatcher's `_hints.txt` names pre-6.x Voisus firmware as a legacy
pattern that embeds session tokens directly in URL query strings. If the admin
UI responds and the version hints at pre-6.x, grep captures for `?sid=`,
`?token=`, or `?auth=` in the query and record them separately — tokens in a
URL end up in proxy logs, referer headers, and bookmarks. The dispatcher names
no Voisus CVE IDs (there is no public CVE DB for Voisus); consult the
customer's vulnerability feed and ASTi's own advisory page.

### Port 4000 — presumptive ACE banner (no framing validation)
The aranum dispatcher captures the first 64 bytes of the 4000/tcp banner **without**
sending an ACE handshake probe. ACE is a proprietary framed protocol; sending a
malformed frame can disrupt live sim comms, which is unacceptable on a training range.

**The dispatcher does NOT validate ACE framing.** Any non-empty TCP response on port
4000 produces a `Voisus ACE-channel banner` hit — a low-confidence presumption, nothing
more. Confirm the service is actually ACE Studio (rather than some other binary
listener on 4000) by:
- correlating with a positive Voisus admin-UI fingerprint on 4040/4443 of the same host
- inspecting the hex/strings output recorded in `$OUT/<ip>/voisus_ace_4000.bin` against
  known ACE Studio framing docs or a reference deployment
- marking the finding `low-confidence` / `LAB-UNTESTED` until a live Voisus is on hand

## Avoid (don't do during triage)
- No credential submission to 4040/4443 unless the engagement covers it.
- No crafted frame to 4000 — treat it as record-only.
- No continuous polling of `/api/v1/status` — simulators run on tight real-time
  budgets and HTTP noise can affect audio quality.
- Confirm engagement scope explicitly before any follow-up: ASTi gear is almost
  always inside a classified or export-controlled perimeter.

Each Voisus sub-probe guards its own tool — the admin probe skips when curl is missing (not installed) and the ACE probe skips when nc is missing, each with a dependency-skipping line so a partially tooled host still produces usable evidence from whichever path did run.

<!-- rev10:capabilities:start -->
<!-- synced from enum-voisus.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--port`
- `--targets`
- `--timeout`

### External tools used

`curl`, `host`, `nc`, `net`

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.31)

**Kind:** HONEST-SKIP — no free rootless real implementation of this protocol exists on Docker Hub or in Debian stable, so the v8 sweep does not run `enum-voisus.sh` against a live daemon.

**Why skipped:** The `voisus` dispatcher targets ASTi Voisus simulator communication system management endpoints (`/api/radio/state`, `/api/role`, `/api/presets`). Voisus is proprietary military/simulation training software — no free rootless Docker image exists for the real Voisus HTTP API server.

A HONEST-SKIP row is explicitly **not** a live validation. The dispatcher continues to be covered by unit tests under `aranumtoolkit/tests/` that parse captured real-response fixtures extracted from real engagement evidence. To promote this dispatcher to REAL-DAEMON, we would need a free rootless upstream implementation of the protocol; see the OPSEC §9 and Docker-image hunt log in the v0.36.27 release notes for the alternatives that were evaluated and rejected.

<!-- v8_validation:end -->

