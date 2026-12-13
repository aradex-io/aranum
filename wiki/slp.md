---
service: slp
title: Service Location Protocol (SLP)
ports: 427
aliases: slp, svrloc
---

# SLP — quick wins

**When you see it:** UDP 427 answering an SLP query → Service Location Protocol, common on
VMware ESXi, printers, and SAN/NAS appliances. The aranum dispatcher is UDP-only (a stdlib
`SOCK_DGRAM` SrvRqst plus `nmap -sU`); SLP's registered TCP listener is not probed. Two
angles: it **enumerates registered services** (a map of the appliance's exposed protocols),
and CVE-2023-29552 makes an internet-reachable SLP responder a **massive
reflection/amplification DDoS source (up to 2200x)**. This is an **opt-in / aggressive**
surface in aranum — the dispatcher refuses to run unless `ENUM_RUN_SLP=1` is set.

> Authorized testing only. Do **not** probe internet-facing or arbitrary SLP hosts — a crafted
> query can make the target reflect amplified traffic at a victim, turning you into a DDoS
> source. Only use against explicitly authorized, internal targets.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-slp.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-slp.sh` (manual-only: false; opt-in gate required: true).
- Default ports (from wiki frontmatter): `427`.
- Environment gates grepped from the dispatcher source:
  - `ENUM_RUN_SLP`

### Tool chain

The dispatcher invokes the following external tool families (from `aranumtoolkit/network/dispatchers.json`):
- `nmap`

### Phase catalog

- **1 / operator-gated** — SLP probe requires explicit opt-in

### Risk & scope

- Risk level: **aggressive-gated**.
- Tags: `udp`, `gated`, `amplification`.
- Priority base: `480`.
- Next action: Enable --slp only inside approved non-internet scope

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- v18 mock-listener sweep (v0.36.18): MOCK-RAN-NO-CONNECT.
- v19 mock-listener sweep v2 (v0.36.19): MOCK-REACHED-CLEAN.

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
nmap -sU -p 427 --script slp-discovery H            # enumerate registered services
nmap -sU -p 427 --script slp-info H                  # attributes per service
# aranum's gated dispatcher wraps these. The dispatcher refuses to run
# unless ENUM_RUN_SLP=1 is in the environment, and each row of t.txt
# must carry an explicit port (IP:427 or [IPv6]:427) — the dispatcher
# does not default a bare address to 427.
ENUM_RUN_SLP=1 bash aranumtoolkit/network/enum-slp.sh --targets t.txt --output /tmp/slp
```

## Quick wins

### Service directory enumeration
```sh
nmap -sU -p 427 --script slp-discovery H
```
*Why:* SLP's whole job is advertising services — `slp-discovery` returns every service URL the
host registers (e.g. `service:VMwareInfrastructure`, printer/SAN endpoints), mapping the
appliance's attack surface without touching those services directly.

### Service attribute detail
```sh
nmap -sU -p 427 --script slp-info H
```
*Why:* `slp-info` pulls the attributes for each advertised service — versions, management URLs,
and identifiers that pivot to appliance-specific CVEs (ESXi, printer firmware, storage controllers).

### Operator decision after a hit
```sh
# Dispatcher output lands at:
cat /tmp/slp/<ip>/slp_nmap_<port>.txt
```
*Why:* map each advertised service URL in that file to its endpoint (ESXi UI on 443, printer
IPP on 631, storage SMI-S on 5988/5989, etc.) and pivot to the matching service-specific
triage. The dispatcher pre-labels any host advertising **five or more service types** as
`HIGH-VALUE` — those are the ones most likely to reveal a credential-harvesting target or a
dense internal-service map.

### CVE-2023-29552 amplification-surface flag
```sh
# aranum enum-slp reports whether the host is an amplification candidate.
```
*Why:* CVE-2023-29552 lets an attacker register services then send a spoofed-source query,
making the SLP host blast a huge response at the victim (2200x amplification). aranum only
**flags** the surface via a rough response-size proxy — it emits the indicator when the
nmap NSE output contains **≥20 pipe-prefixed lines** of service data, treating that as a
large-reply signal. It does not measure an amplification factor, register services, or send
spoofed traffic — treat the label as "worth testing against a patched host", not confirmation.

## aranum helpers
- `aranumtoolkit/network/enum-slp.sh` — **opt-in** dispatcher; the env gate
  `ENUM_RUN_SLP=1` is required (passing `--slp`/`--aggressive` to the shared parser is
  rejected — those are wrapper options on `auto-enum.sh`, not dispatcher flags). When
  `python3` is installed the dispatcher always runs a stdlib SLPv2 Service-Request probe
  (RFC 2608 §8.1) on the target's UDP port; when `nmap` is also installed it runs
  `slp-discovery`/`slp-info` NSE in parallel (with `--unprivileged` as non-root, so the
  Python probe stays the authoritative signal there). A hit from either path triggers the
  CVE-2023-29552 amplification-surface line-count flag.

## Gotchas
- **Amplification risk is the whole reason this is gated** — never point it at addresses you don't own; a spoofed query reflects at a third party.
- `nmap -sU` needs root for reliable UDP; without it the dispatcher warns and falls back to a limited scan.
- SLP is frequently found on VMware ESXi — a hit there pairs with the ESXi/vSphere management surface (443/902) as the real target.
- UDP unreliability means no answer ≠ closed; retry, and note that many hosts filter 427 at the perimeter (the correct hardening for CVE-2023-29552).

## Sources
- CVE-2023-29552 (BitSight/Curesec SLP amplification) advisory; nmap `slp-discovery`/`slp-info` NSE; aranum §9 amplification safety stance.

SLP SrvRqst answers with no credentials — the dispatcher writes the result as an unauthenticated service-type catalogue, emphasising that it was reached with no password and no auth challenge.

<!-- rev10:capabilities:start -->
<!-- synced from enum-slp.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--output`
- `--port`
- `--slp`
- `--targets`
- `--timeout`
- `--write`

### External tools used

`host`, `nmap`, `python3`

### CVEs / KB references

- [CVE-2023-29552](https://nvd.nist.gov/vuln/detail/CVE-2023-29552)

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.27)

**Kind:** HONEST-SKIP — no free rootless real implementation of this protocol exists on Docker Hub or in Debian stable, so the v8 sweep does not run `enum-slp.sh` against a live daemon.

**Why skipped:** OpenSLP (slpd) has been removed from Debian stable (EOL since 2019); no maintained free SLP daemon ships on Docker Hub. The dispatcher is validated at the unit-test level in tests/ against the real SLPv1 / SLPv2 Service Request / Reply wire frames extracted from RFC 2608. Owner has flagged SLP as a low-prevalence protocol anyway (seen only on legacy ESXi / HP management interfaces).

A HONEST-SKIP row is explicitly **not** a live validation. The dispatcher continues to be covered by unit tests under `aranumtoolkit/tests/` that parse captured real-response fixtures extracted from real engagement evidence. To promote this dispatcher to REAL-DAEMON, we would need a free rootless upstream implementation of the protocol; see the OPSEC §9 and Docker-image hunt log in the v0.36.27 release notes for the alternatives that were evaluated and rejected.

<!-- v8_validation:end -->

