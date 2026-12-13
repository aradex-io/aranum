---
service: flexnet
title: FlexNet Publisher / FLEXlm License Server
ports: 27000-27009
aliases: flexlm, lmgrd, license-daemon
---

# FlexNet / FLEXlm — quick wins

**When you see it:** candidate ports in 27000-27009 — the `lmgrd` range for FlexNet Publisher /
FLEXlm license servers (MATLAB, Cadence, Synopsys, Ansys, COMSOL, Mentor, Altium, Intel/Quartus).
An open port in that range is **not** proof: aranum requires a positive FlexNet banner on connect
(`lmgrd`/`FLEXlm`/`FLEXnet`/`License server status`/`5279`, or the legacy 0x2A protocol byte) before
treating the endpoint as FlexNet. A silently-dropping port looks the same to a port scanner but is
skipped by the dispatcher. Confirmed, `lmstat` discloses every licensed product, version, and the
usernames/hostnames currently checked out.

> Authorized testing only. Triage is read-only. This is an information-disclosure surface —
> `lmstat` queries are read-only but noisy; no write path is documented here.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-flexnet.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-flexnet.sh` (manual-only: false; opt-in gate required: false).
- Default ports (from wiki frontmatter): `27000-27009`.
- No `ENUM_*` environment gate variables in the dispatcher source — `OUT` and credential vars (`ENUM_USER`, `ENUM_PASS`, `ENUM_HASH`) are the only inputs.

### Tool chain

`aranumtoolkit/network/dispatchers.json` records no external tool family for this dispatcher — it executes using only stdlib / kernel facilities (raw sockets, `/dev/tcp`, or a shelled builtin) and does not require a third-party binary on the operator's host.

### Phase catalog

- **1 / discovery** — FlexNet banner detection
- **2 / enumeration** — License inventory checks

### Risk & scope

- Tags: `license`, `engineering`.
- Priority base: `560`.
- Next action: Review lmstat disclosure for users/products

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- v18 mock-listener sweep (v0.36.18): MOCK-REACHED-CLEAN.
- v19 mock-listener sweep v2 (v0.36.19): MOCK-REACHED-CLEAN.

<!-- v36_25_ref_end -->

## Triage (read-only)

The dispatcher only probes the exact port passed in — it does not auto-scan 27000-27009, so
feed each discovered port as its own target and then follow up on the reported `<PORT>`.

```sh
nc -nv -w 4 H <PORT>                           # banner / connectivity check
nmap -sV -p 27000-27009 H                      # discover candidate lmgrd ports
lmutil lmstat -a -c <PORT>@H                   # full status against the exact detected port
```
After a dispatcher hit, inspect `flexnet_<PORT>_lmstat.txt`. If it is missing or lacks any
`Users of <feature>:` rows, install `lmutil` locally (ships with the vendor product — MATLAB's
`bin/glnxa64`, Cadence's `tools.lnx86`, etc.) and rerun `lmstat -a -c <PORT>@H` before
concluding "no disclosure". `lmstat` runs only after positive banner detection, so a silent
port yields no lmstat file at all.

## Quick wins

### Full license inventory via lmstat
```sh
lmutil lmstat -a -c <PORT>@H
```
*Why:* `lmstat -a` discloses every licensed feature, its version, total/available seats, and
the `user@host` of each active checkout — a map of who runs what expensive EDA/simulation
software and on which internal hosts. A dispatcher `UNAUTH lmstat disclosure` hit fires only
when at least one `Users of …` feature row is present; the reported user count is a heuristic
and may underreport.

### Per-feature diagnostics
```sh
lmutil lmdiag -c <PORT>@H
```
*Why:* `lmdiag` reveals feature-level detail (expiry, vendor string, host binding, and the
server-side license-file path) — useful for spotting node-locked licenses and stale/borrowed
seats, and for locating the file to correlate against any leaked license.

### Server hostid / vendor daemon enumeration
```sh
lmutil lmhostid               # run LOCALLY to see your own hostid
nmap -sV -p 27000-27100 H | grep -i flex
```
*Why:* `lmhostid` reports the machine on which it runs — it does **not** read a remote server's
hostid; the dispatcher's follow-up hint only writes `lmutil lmhostid` with no argument. To
associate a hostid with a given server, you need a license file from it. The vendor daemon
listens on an ephemeral port (often just above 27009) — enumerate the range to fingerprint the
exact product. Beyond the common MATLAB (`MLM`) and Synopsys (`snpslmd`) daemons, the
dispatcher's hints list Cadence (`cdslmd`), Ansys (`ansyslmd`), COMSOL (`LMCOMSOL`), Mentor/
Siemens (`mgcld`), Altium (`altiumlmd`), and Intel/Quartus (`quartuslm`) mappings.

## aranum helpers
- `aranumtoolkit/network/enum-flexnet.sh` — dispatcher. Per supplied target port only:
  collects a 5-second banner via `nc`, applies the two-evidence match (banner non-empty **and**
  matches `lmgrd|FLEXlm|FLEXnet|License server status|5279` or begins with 0x2A). Non-matching
  ports have their banner file deleted and are skipped — they are not cleared as "non-FlexNet",
  they are left ambiguous. On a positive banner, if `lmutil` is on the operator's host, runs
  `lmutil lmstat -a -c <PORT>@<IP>` with a 20-second timeout; the dispatcher fires an UNAUTH
  disclosure hit only when `Users of <feature>:` rows are present. `--timeout` does **not**
  govern either probe — banner collection is fixed at 5/4 seconds, `lmstat` at 20 seconds.
  Runtime deps: `nc` (required), `timeout` (unconditional), `lmutil` (conditional).

FlexNet license servers routinely leak feature counts and active-user lists over an unauthenticated lmstat response; the dispatcher's UNAUTH line is what records that unauthenticated surface, so even a hardened-looking FLEXlm deployment deserves a second look.


## Gotchas
- `lmutil` must be installed on your box (ships with the vendor product, e.g. MATLAB's `bin/glnxa64`) — the dispatcher falls back to banner-only evidence without it, and the lmstat follow-up never fires.
- The `lmgrd` master port (27000-27009) is fixed, but the **vendor daemon** picks a random high port each restart unless pinned — firewall rules often miss it.
- No default credentials — FLEXlm has no auth; the finding is **disclosure**. The dispatcher
  does not fingerprint an `lmadmin`/`lmgrd` version and performs no CVE mapping: any
  version-specific CVE claim must come from an independent probe (e.g. `lmgrd -v` locally, or
  the binary's version string from the server administrator) — not from the dispatcher output.
- Usernames/hostnames leaked by `lmstat` feed straight into AD/user-enum and lateral targeting.
- The capabilities block lists `nc`; the dispatcher also requires `timeout` and conditionally
  `lmutil` at runtime.

## Sources
- Revenera FlexNet Publisher `lmutil`/`lmstat` reference; HackTricks license-server notes; aranum iteration I-C.

The FlexNet License Manager daemon responds to the lmutil status query if it is listening on 27000 — the dispatcher writes a liveness line (daemon alive and answered) when that status handshake succeeds.

<!-- rev10:capabilities:start -->
<!-- synced from enum-flexnet.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--port`
- `--targets`
- `--timeout`

### External tools used

`nc`

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.31)

**Kind:** HONEST-SKIP — no free rootless real implementation of this protocol exists on Docker Hub or in Debian stable, so the v8 sweep does not run `enum-flexnet.sh` against a live daemon.

**Why skipped:** The `flexnet` dispatcher targets Flexera FlexLM / lmgrd license-server endpoints. Flexera is proprietary licensing middleware — no free rootless Docker image exists for the real lmgrd daemon, and vendor-shipped lmgrd binaries are per-publisher and license-locked.

A HONEST-SKIP row is explicitly **not** a live validation. The dispatcher continues to be covered by unit tests under `aranumtoolkit/tests/` that parse captured real-response fixtures extracted from real engagement evidence. To promote this dispatcher to REAL-DAEMON, we would need a free rootless upstream implementation of the protocol; see the OPSEC §9 and Docker-image hunt log in the v0.36.27 release notes for the alternatives that were evaluated and rejected.

<!-- v8_validation:end -->

