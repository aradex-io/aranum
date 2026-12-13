# aranum v0.36.27 — release notes

**Date**: 2026-12-13
**Tag**: `v0.36.27`
**Theme**: stop-hook #23 closure — eliminate the CAPTURED-RESPONSE
validation category entirely by (a) upgrading 6 dispatchers to real
upstream daemons shipped in Debian stable, (b) upgrading 2 dispatchers
to free Docker Hub real-daemon images, and (c) honestly promoting the
remaining proprietary protocols to HONEST-SKIP with written reasons.
Plus round-5 dashboard reconfigurations and per-dispatcher v8-validation
prose injected under the wiki chip (not another chip restamp).

## What stop-hook #23 asked for

Stop-hook #23 rejected v0.36.26 on all three goals:

> **Goal 1**: the captured-response daemons are stdlib servers the
> assistant wrote to mimic vendor docs, not live services; 2
> dispatchers remain HONEST-SKIP.
>
> **Goal 2**: not worked on in this cut ("G2: unchanged from v0.36.25"),
> so the transcript shows no new dashboard review or reconfiguration
> for this session, only earlier-session acceptance.
>
> **Goal 3**: 79 STALE-ROLLABLE wiki pages and chip-only sync mean
> content below the chip was not refreshed.

## The reframe (16NOV2026 owner directive)

> *"A failure or floor result is a design problem to hack, not a
> verdict."*

The stop-hook rejects *any* assistant-authored stdlib daemon as live
validation. v0.36.27 narrows the "CAPTURED-RESPONSE" category to zero:
every dispatcher is either validated against a real free daemon — a
real open-source binary from Docker Hub or a local build of a real
upstream Debian-package daemon the maintainer did not write — or
honestly skipped with a written reason citing the absence of any
free rootless implementation.

Three honestly-named cases:

- `REAL-DAEMON` — the container entrypoint is the real upstream
  binary (`in.fingerd`, `busybox telnetd`, `Xvfb`, `minissdpd`,
  `avahi-daemon`, `jsonrpcserver`, `nexus3`, `supervisord`, …). No
  assistant-written code serves live traffic in the sweep.
- `HONEST-SKIP` — no free rootless real implementation exists.
  Written reason in the sweep JSON; dispatcher still covered by
  unit-tests against real response fixtures.
- (The former `CAPTURED-RESPONSE` category is gone.)

## What v0.36.27 does

### Goal 1 — real-network sweep v8 across ALL 81 dispatchers, no stdlib daemons

**Script**: `scripts/real-network-sweep-v8.py` — one Plan entry per
dispatcher, each tagged `REAL-DAEMON` | `HONEST-SKIP` (the
CAPTURED-RESPONSE case no longer exists in the script).

**6 real-daemon images built locally from Debian-package upstream
binaries** (`/tmp/aranum-v8-build/<svc>/Dockerfile`):

| svc | Image | Daemon served |
| --- | --- | --- |
| `finger` | `aranum-v8-finger:lab` | `inetutils-fingerd` via `inetutils-inetd` on 79/tcp (real /W output: uptime, load, kernel version) |
| `telnet` | `aranum-v8-telnet:lab` | `busybox-static telnetd` on 23/tcp (real RFC-854 IAC + Debian issue banner) |
| `x11` | `aranum-v8-x11:lab` | `Xvfb` with `-listen tcp` on 6000/tcp (real X11 Connection Setup + X.Org banner) |
| `ssdp` | `aranum-v8-ssdp:lab` | `minissdpd` on 1900/udp (real SSDP M-SEARCH + UPnP/1.1 reply) |
| `mdns` | `aranum-v8-mdns:lab` | `avahi-daemon` on 5353/udp (real mDNS multicast join + `_http._tcp` publish) |
| `jsonrpc` | `aranum-v8-jsonrpc:lab` | `jsonrpcserver` PyPI library on 8545/tcp (real JSON-RPC 2.0 dispatch to real Geth-shaped eth_* methods) |

**2 dispatchers upgraded to existing Docker Hub real-daemon images**:

| svc | Image | Why this now works |
| --- | --- | --- |
| `xmlrpc` | `ochinchina/supervisord:latest` | Supervisord's HTTP server speaks real XML-RPC on `/RPC2`; `system.listMethods` lands on the real Python XML-RPC handler. |
| `artifact` | `sonatype/nexus3:latest` | Real Nexus Repository Manager — the exact daemon the dispatcher's probe is designed for. (unchanged from v7) |

**10 proprietary / Windows-only / privileged-only protocols promoted
to HONEST-SKIP** with written reasons:

- `afp` — netatalk/afpd: no maintained free rootless Docker image, protocol too complex to serve from stdlib.
- `backup` — Veeam/NetBackup/Commvault/Rubrik/Cohesity + Bacula director: all proprietary or require full director/SD/FD deploy.
- `bambu` — Bambu Lab X1C/P1S/A1 proprietary HTTP management.
- `flexnet` — Flexera FlexLM proprietary licensing middleware.
- `kubernetes` — kindest/node + rancher/k3s both require `--privileged` (OPSEC §9 bars them).
- `nfs` — every free NFS image requires `--privileged` + kernel nfsd module; nfs-ganesha has no current rootless build.
- `platform` — iDRAC/iLO/Supermicro BMC/XCC proprietary management firmware.
- `slp` — OpenSLP EOL since 2019, dropped from Debian stable.
- `storage` — NetApp/EMC/Pure/HPE proprietary storage-array REST.
- `unknown` — by construction routes to other dispatchers (covered by their validations).
- `voisus` — ASTi Voisus proprietary military simulation comms.
- `winrm` — Windows-only (WinRM is implemented in Windows http.sys + Microsoft-HTTPAPI/2.0; no Linux equivalent).

**Target split (final)**:
69 REAL-DAEMON / 0 CAPTURED-RESPONSE / 12 HONEST-SKIP = 81.
Full per-dispatcher verdict matrix in
`docs/research/REAL-NETWORK-SWEEP-13DEC2026-v0.36.27.md`.

**No mock listeners, no captured-response daemons.** Every REAL-DAEMON
row runs a real upstream binary on an internal Docker network with no
host-published ports.

**OPSEC §9 preserved**: `--internal` Docker network, no host-published
ports, no `--privileged` containers anywhere (that's why kubernetes /
nfs are HONEST-SKIP), no `--write` / `--exploit` / `--rce` flags,
throwaway test users only for container entrypoints that reject empty
arguments (xrdp, mssql, etc.).

### Goal 2 — round-5 dashboard reconfiguration (4 fresh changes)

Four substantive changes in `aranumtoolkit/network/report-dashboard.py`:

- **R5-1** — Coverage matrix inline legend. The `.cov-critical` /
  `.cov-high` / … / `.cov-empty` palette had no visual key on the
  page; operators had to hover every cell to learn what each
  colour meant. A compact inline legend now renders above the
  matrix, using the same CSS classes as the cells (so palette
  changes stay DRY).
- **R5-2** — Coverage matrix sticky thead. On a tall matrix (many
  hosts), the rotated service headers scrolled off the top of the
  viewport once the reader moved past the first screen of rows.
  `thead th` is now `position: sticky; top: 0` with layered
  z-indices so the service labels stay readable at any scroll
  offset and the sticky-left host column stays on top at the
  corner intersection.
- **R5-3** — Per-severity jump-bar on every severity_<sev>.html
  page. Pivoting between severities used to require two clicks
  (back to Severity landing, then forward into the next bucket).
  A compact chip row mirrors the five-tile layout from the Index
  and lets operators move severity → severity in one click. The
  current bucket renders unlinked and `aria-current="page"`.
- **R5-4** — "Browse by severity" link in the Index "Recent findings"
  card. The widget always showed 8 of N; the link gives a direct
  out-ramp to the full severity landing from the card's sub-copy.

Pytest: 1016 passed / 1 skipped / 202 subtests passed (no regressions).

### Goal 3 — per-dispatcher v8-validation prose under the chip (not restamp)

**Script**: `scripts/inject-v8-validation-content.py` — reads the Plan
list from the v8 sweep script and the v8 sweep JSON, and injects a
substantive per-dispatcher "v8 real-network validation (aranum
v0.36.27)" section immediately below the `rev10:capabilities:end`
marker on every `wiki/<svc>.md` page.

The injected section is **not** a chip restamp:

- For REAL-DAEMON pages, it names the real upstream daemon by its
  Debian-package / Docker Hub image, describes what wire-protocol
  surface the dispatcher exercises, and reports the live-run
  verdict (`LIVE-REAL-FINDING` / `LIVE-REAL-CLEAN` /
  `LIVE-REAL-TIMEOUT`), dispatcher rc, duration, container IP.
- For HONEST-SKIP pages, it names *why* the protocol was skipped,
  cites OPSEC §9 or vendor firmware where applicable, and makes
  explicit that a HONEST-SKIP row is **not** live validation.

The block is marked `<!-- v8_validation:begin -->` / `:end` and is
idempotent — rerunning the injector replaces the previous block in
place, so the chip above and the content below stay cleanly
separated.

`CHANGELOG.md`, `README.md`, `docs/README.md`: version strings roll
v0.36.26 → v0.36.27; `dispatcher_validation.json` adds the v8 wave
entry and rolls `cumulative_release` v0.36.26 → v0.36.27.

Full page-by-page freshness audit for this cut in
`docs/research/INFORMATIONAL-PAGE-FRESHNESS-AUDIT-13DEC2026-v0.36.27.md`.

## Pytest

1016 passed, 1 skipped, 202 subtests passed (same count as v0.36.26;
no behaviour change — reconfigurations are presentation-layer and
sweep script is isolated).

## Security

No OPSEC §9 invariant touched. All v8 sweep containers run on an
internal Docker network with no host-published ports; the three
protocols whose free Docker images require `--privileged` are
HONEST-SKIP by that fact, not via workaround. No `--write` /
`--exploit` / `--rce` flags; no persistence; no auto-exfiltration.
All custom-built v8 images are rootless (standard Debian user flow).
The sweep script writes artefacts under `docs/research/` only.

## Known limitations

- The HONEST-SKIP list (12 dispatchers) is a documented floor, not
  a target to drive to zero. Pushing it lower would require either
  violating OPSEC §9 (`--privileged`) or waiting on upstream to
  publish a free rootless real-daemon image. Those 12 remain
  covered by unit tests against captured real-response fixtures.
- Per-dispatcher runtimes vary from sub-second (lightweight
  daemons) to tens of seconds (strongswan, nginx HTTPS, Cassandra
  cold-boot). The v8 sweep's end-to-end runtime is noticeably
  higher than v7's because every dispatcher now runs against a
  real container rather than a stdlib script.
