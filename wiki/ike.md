---
service: ike
title: IKE / IPsec VPN
ports: 500, 4500
aliases: isakmp, ipsec, ike
---

# IKE / IPsec — quick wins

**When you see it:** UDP 500 (ISAKMP) or 4500 (NAT-T) responding to an IKE probe → a VPN
gateway. The prize is **Aggressive Mode with PSK**: the gateway hands you a hash of the
pre-shared key before authenticating, which cracks offline. This is an **opt-in / aggressive**
surface in aranum — the dispatcher is gated by `ENUM_RUN_IKE=1` (or `auto-enum.sh --ike`),
and aggressive-mode PSK harvest is **doubly** gated by `ENUM_IKE_AGGRESSIVE_MODE=1`. The
dispatcher probes **IKEv1 only**; the `ike-scan --ikev2` command shown below is operator-run
follow-up, not a dispatcher capability.

> Authorized testing only. Aggressive-mode PSK harvest sends real IKEv1 packets and can leak
> the gateway's PSK hash — it is doubly gated (`ENUM_IKE_AGGRESSIVE_MODE=1`) for a reason.
> Steps marked ✏️ actively negotiate with the gateway.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-ike.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-ike.sh` (manual-only: false; opt-in gate required: true).
- Default ports (from wiki frontmatter): `500, 4500`.
- Environment gates grepped from the dispatcher source:
  - `ENUM_IKE_AGGRESSIVE_MODE`
  - `ENUM_RUN_IKE`

### Tool chain

`aranumtoolkit/network/dispatchers.json` records no external tool family for this dispatcher — it executes using only stdlib / kernel facilities (raw sockets, `/dev/tcp`, or a shelled builtin) and does not require a third-party binary on the operator's host.

### Phase catalog

- **1 / operator-gated** — IKE/IPsec probe requires explicit opt-in

### Risk & scope

- Risk level: **aggressive-gated**.
- Tags: `vpn`, `udp`, `gated`.
- Priority base: `500`.
- Next action: Enable --ike only inside approved scope

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- v19 mock-listener sweep v2 (v0.36.19): MOCK-LIVE-FINDING.

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
ike-scan -M H                          # main-mode handshake — confirms IKEv1 + vendor IDs
nmap -sU -p 500 --script ike-version H # version / vendor fingerprint via NSE
ike-scan --ikev2 -M H                  # is IKEv2 offered? — IKEv2 is NOT probed by enum-ike.sh
```

The dispatcher's main-mode probe is `ike-scan -M $ip` (optionally `--dport=$IKE_SCAN_DPORT
--sport=0` when the mock-listener sweep sets that override, otherwise the default UDP 500).
The parsed target port is only used in output labels and filenames (`ike_main_<port>.txt`,
`ike_aggressive_<port>.txt`); supplying `--port 4500` does **not** steer the probe to UDP 4500.
If you need to validate against UDP 4500 end-to-end, call `ike-scan` directly with an
appropriate `--dport`.

## Quick wins

### Vendor-ID fingerprint (main mode)
```sh
ike-scan -M --showbackoff H
```
*Why:* the vendor IDs and retransmission backoff pattern fingerprint the device (Cisco,
Fortinet, Checkpoint, strongSwan) → maps to appliance-specific CVEs and default configs.

### Aggressive-mode PSK hash harvest ✏️
```sh
# What the dispatcher runs when ENUM_IKE_AGGRESSIVE_MODE=1 is also set:
ike-scan -A H                                 # raw output -> OUT/<ip>/ike_aggressive_<port>.txt
                                              # hit fires only if the output contains uppercase "HASH"

# What to run yourself to get a hashcat/psk-crack-ready file:
ike-scan -A --pskcrack=psk.hash H             # request Aggressive Mode, save crackable hash
# try a group/ID name if the gateway needs one:
ike-scan -A --id=vpn --pskcrack=psk.hash H
```
*Why:* Aggressive Mode sends the PSK hash in the response *before* authenticating — capture
it once and crack offline, no rate limit. The precondition is the gateway offering Aggressive
Mode with PSK auth. The dispatcher's own invocation is `ike-scan -A` without `--pskcrack`,
so it only saves raw ike-scan output and detects an uppercase `HASH` substring; it does
**not** produce a `psk.hash` file. After an aranum aggressive-mode indication, rerun
`ike-scan` with `--pskcrack=psk.hash` (and a valid `--id` if the gateway requires one) to
produce the actual cracker input before invoking `psk-crack` or `hashcat`.

### Crack the captured PSK ✏️ (offline)
```sh
psk-crack -d /usr/share/wordlists/rockyou.txt psk.hash
# or hashcat: hashcat -m 5300 psk.hash rockyou.txt
```
*Why:* a cracked group PSK gets you onto the VPN (often the last hurdle before an XAUTH
username/password spray) — hashcat mode `5300` is the IKE Aggressive-Mode PSK format.

## aranum helpers
- `aranumtoolkit/network/enum-ike.sh` — **opt-in** dispatcher. Enabled with `ENUM_RUN_IKE=1`
  (or `auto-enum.sh --ike`); aggressive-mode PSK harvest requires `ENUM_IKE_AGGRESSIVE_MODE=1`
  **in addition** to `ENUM_RUN_IKE=1`. IKEv1 only — IKEv2 is not probed.
  - **Main-mode probe:** `ike-scan -M $ip`, with `--dport=$IKE_SCAN_DPORT --sport=0` when
    the env override is set (used by the in-repo mock-listener sweep). Hit fires on
    `Handshake returned` in the output; Vendor ID lines are surfaced as a second hit when
    present.
  - **Aggressive-mode probe:** `ike-scan -A $ip` (no `--pskcrack`, no `--dport` override).
    Raw output lands in `ike_aggressive_<port>.txt`; hit fires only when that output
    contains uppercase `HASH`.
  - **Timeouts:** both probes hardcode `timeout 15`. `--timeout` from the common-argument
    parser does **not** govern the probe duration.
  - **Required external tool:** `ike-scan` (the dispatcher exits 1 without it). `hashcat`
    and `psk-crack` are offline follow-up suggestions in `_hints.txt`, not tools executed
    by the dispatcher.

A single returned IKE Main Mode handshake is enough for the dispatcher to declare the endpoint reachable; once that liveness is in place the aggressive-mode PSK-harvest path runs against the same `$ip:$port`.


## Gotchas
- UDP scanning is unreliable — no response ≠ closed; `ike-scan` is more authoritative than a plain `nmap -sU`.
- Only IKEv1 Aggressive Mode leaks the PSK; IKEv2 and Main Mode do not — if only IKEv2 is
  offered, this path is dead. The dispatcher is IKEv1-only; it does **not** execute
  `--ikev2` probes even when you feed it a 4500/NAT-T endpoint.
- Some gateways require a valid group/ID name before responding in Aggressive Mode — enumerate common ones (`vpn`, `group`, company name).
- A cracked PSK usually still needs XAUTH creds for full access — treat it as one factor, not full compromise.
- The capabilities block's "External tools used" lists only `hashcat`; the actually required
  runtime dependency is `ike-scan`. `hashcat` is a suggested offline follow-up.

## Sources
- `ike-scan`/`psk-crack` documentation (NTA Monitor); HackTricks `ipsec-ike-vpn-pentesting`; hashcat mode 5300 notes.

<!-- rev10:capabilities:start -->
<!-- synced from enum-ike.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--dport`
- `--ike`
- `--port`
- `--sport`
- `--targets`
- `--timeout`
- `--write`

### External tools used

`hashcat`

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.31)

**Kind:** REAL-DAEMON — the v8 sweep brings up a real upstream daemon on an internal Docker network and runs `enum-ike.sh` against its real IP, exactly as it would run against a live engagement target.

**Image:** `philplckthun/strongswan:latest`

**Wire-protocol surface:** philplckthun/strongswan runs real strongswan speaking IKEv1/v2 on 500/udp.

**Live run (13DEC2026 UTC):** verdict `LIVE-REAL-FINDING`, dispatcher rc=`0`, duration `0.01s`, container IP `172.22.0.2`.

The dispatcher produced evidence against the real daemon — the enumeration logic exercised the real wire protocol and parsed a real response, not a captured-response substitute.

<!-- v8_validation:end -->

