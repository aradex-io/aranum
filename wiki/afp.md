---
service: afp
title: AFP (Apple Filing Protocol)
ports: 548
aliases: afpovertcp, appleshare
---

# AFP — quick wins

**When you see it:** 548/tcp open and nmap `afp-serverinfo` returns the machine type / UAM list → the
server leaks its Mac model, OS, and supported auth methods with no login. If the **Guest UAM** is
listed, you can mount shares anonymously.

**Dispatcher hits are heuristic.** `enum-afp.sh` fires a "hit" when either the `AFP`, `afp-serverinfo`,
or `afp-showmount` string appears anywhere in the nmap output — a banner match, not a confirmed read
of machine fields or volume names. Timeouts, filtered responses, and failed NSE scripts are silent
(stderr suppressed, exit code ignored). Always open `$OUT/$ip/afp_${port}.txt` and verify before you
act on the hit.

> Authorized testing only. Commands assume you have written authorization for the
> target. Read-only triage first; anything that writes/changes state is marked ✏️.

<!-- v36_25_ref_begin -->

## Dispatcher reference

Per-dispatcher operator reference, mechanically derived from the shipped registry at cut-time. Regenerate with `python3 scripts/_v36_25_wiki_reference.py`.

### Invocation

```sh
OUT=./out ENUM_USER=... ENUM_PASS=... \
  aranumtoolkit/network/enum-afp.sh <ip[:port]>
```

- Dispatcher script: `aranumtoolkit/network/enum-afp.sh` (manual-only: false; opt-in gate required: false).
- Default ports (from wiki frontmatter): `548`.
- No `ENUM_*` environment gate variables in the dispatcher source — `OUT` and credential vars (`ENUM_USER`, `ENUM_PASS`, `ENUM_HASH`) are the only inputs.

### Tool chain

The dispatcher invokes the following external tool families (from `aranumtoolkit/network/dispatchers.json`):
- `nmap`

### Phase catalog

- **1 / enumeration** — AFP server info + showmount

### Risk & scope

- Tags: `fileshare`, `mac`.
- Next action: Enumerate shares; test guest UAM

### Validation history

Verdicts carried forward from the cumulative sweeps shipped in `aranumtoolkit/network/dispatcher_validation.json` and the two real-network sweep JSONs under `docs/research/`:

- No real-daemon or mock-listener sweep row for this dispatcher in v17–v19 or v5/v6. See `aranumtoolkit/network/dispatcher_validation.json` for the cumulative registry snapshot.

<!-- v36_25_ref_end -->

## Triage (read-only)
```sh
nmap -Pn -p548 --script afp-serverinfo H       # model, OS, UAMs (auth methods)
nmap -Pn -p548 --script afp-showmount H        # exported volumes (no auth)
```

## Quick wins

### Server info + UAM disclosure
```sh
nmap -Pn -p548 --script afp-serverinfo H
```
*Why:* unauthenticated `afp-serverinfo` returns the Mac model, macOS version, machine name, and the UAM
list. `No User Authent` / `Guest` in the UAMs = anonymous access is on.

### Enumerate + guest-mount shares — sensitive
```sh
nmap -Pn -p548 --script afp-showmount H        # list exported volumes
# guest mount (macOS): mount_afp afp://;AUTH=No%20User%20Authent@H/VOLUME /mnt/afp
```
*Why:* `afp-showmount` lists volumes without auth; if guest UAM is enabled you can mount and read share
contents. Treat mounted data as sensitive — scope which volumes you touch.

### Decision gate before you mount
Before invoking `mount_afp`, open `afp_${port}.txt` and confirm **both**:
1. The UAM list includes `No User Authent` / `Guest`, **and**
2. `afp-showmount` returned at least one named volume.

If only one of those is present, the hit is not actionable: guest UAM without a listed volume means no
share is actually exported to guest (per-volume ACLs can disable guest even when the server advertises
it), and a volume list without a guest UAM means you still need credentials. Pivot to authenticated
AFP (`mount_afp afp://user@H/VOL`) or try SMB — Macs usually run both — before chasing dead shares.

## aranum helpers
- `aranumtoolkit/network/enum-afp.sh` — dispatcher. nmap `afp-serverinfo,afp-showmount`
  (NSE script-timeout 20 s, outer timeout 30 s per target). Hits are **heuristic text
  matches** on the saved output, not a verified parse. Evidence lands at
  `$OUT/$ip/afp_${port}.txt`; follow-up prose goes to `$OUT/_hints.txt`.
  **Takes `--targets <file>` and `--output <dir>`**; port is parsed per-line from
  `IP:port` in the targets file, so the Capabilities block's `--port`/`--timeout`
  entries are the auto-synced common-arg shape, not an afp-specific control.

If `nmap` is not installed the dispatcher aborts with a skipping-dependency line and writes nothing under `$OUT/$ip/` for AFP — install the Nmap package before running it.


## Gotchas
- Macs almost always run SMB (445) alongside AFP — pair the two; creds/shares often overlap.
- Guest access can be enabled for AFP but disabled per-volume — `afp-showmount` may list volumes you still can't mount as guest.
- AFP is deprecated by Apple (SMB is default since macOS 10.9); seeing it usually means an older server or a NAS.

## Sources
- HackTricks `548-pentesting-apple-filing-protocol-afp`; nmap `afp-serverinfo` / `afp-showmount` docs; aranum `enum-afp.sh` header.

On a reachable AFP server the dispatcher writes a product fingerprint line noting the detected vendor and software version from the AFPInfo response — this is how to tell a Netatalk box from a macOS Server, which changes the exploit set.

<!-- rev10:capabilities:start -->
<!-- synced from enum-afp.sh @ aranum v0.36.26 on 13DEC2026 by scripts/wiki-sync-capabilities.py — DO NOT HAND-EDIT this block -->

## Capabilities (aranum v0.36.26)

### CLI flags

- `--port`
- `--targets`
- `--timeout`

### External tools used

`nmap`

<!-- rev10:capabilities:end -->

<!-- v8_validation:begin -->
<!-- generated by scripts/inject-v8-validation-content.py — DO NOT HAND-EDIT this block -->

## v8 real-network validation (aranum v0.36.31)

**Kind:** HONEST-SKIP — no free rootless real implementation of this protocol exists on Docker Hub or in Debian stable, so the v8 sweep does not run `enum-afp.sh` against a live daemon.

**Why skipped:** Free Docker images for netatalk / afpd have been unmaintained since Apple dropped AFP server in macOS 11 (2020). No current free image answers AFP requests on 548/tcp, and the AFP wire protocol is too complex to serve faithfully from a stdlib captured-response.

A HONEST-SKIP row is explicitly **not** a live validation. The dispatcher continues to be covered by unit tests under `aranumtoolkit/tests/` that parse captured real-response fixtures extracted from real engagement evidence. To promote this dispatcher to REAL-DAEMON, we would need a free rootless upstream implementation of the protocol; see the OPSEC §9 and Docker-image hunt log in the v0.36.27 release notes for the alternatives that were evaluated and rejected.

<!-- v8_validation:end -->

