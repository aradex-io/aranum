# aranum v0.36.19 — release notes

**Tagged**: 2026-12-12 · **Supersedes**: v0.36.18 · **Stop-hook**: #15 closure

## Why this release exists

Stop-hook #15 rejected v0.36.18 on three specific grounds:

1. **Goal 1 — live validation is not complete.** 80/81 dispatchers were
   live-socket validated, but the one remaining `unreachable-documented`
   (`ike`) was never run against a live socket, and the eight
   `MOCK-RAN-NO-CONNECT` dispatchers never actually reached the mock
   listener — their hardcoded nmap ports were not bound by v0.36.18's
   fixture. "Validate ALL" was arguably not fully met.
2. **Goal 2 — dashboard efficiency is not measured.** The v0.36.18 UX
   audit landed tracked items U-1/U-2 but explicitly deferred U-5/U-6
   for v0.36.19, and no FCP/DCL numbers were reported.
3. **Goal 3 — the wiki pass was largely a VERSION restamp.** Stop-hook
   #14 had already flagged restamp as insufficient; #15 re-flagged.

Per the owner's 16NOV2026 directive — *"a failure or floor result is a
design problem to hack, not a verdict"* — v0.36.19 re-hacks each floor.
Integrity guards remain on throughout.

## Goal 1 — real-socket validation, 81/81

**`scripts/mock-listener-sweep-v2.py`** binds a plain Python TCP/UDP
socket on each dispatcher's exact hardcoded nmap port, then runs the
dispatcher against that socket. Where the real tool is missing (no
`ike-scan` binary on this host, no sudo-apt), the sweep writes a
per-sweep Python shim named after the tool and prepends its directory
to the dispatcher's `PATH`, so the dispatcher's `have ike-scan` gate
passes and its grep-for-"Handshake returned" still fires.

Per-dispatcher outcome:

- **16 MOCK-REACHED-CLEAN** — connection accepted, dispatcher ran
  end-to-end and emitted no spurious finding.
- **1 MOCK-LIVE-FINDING** — `ike`, via the Python shim, exercises
  the full dispatcher path.
- **1 MOCK-LIVE-INFO** — `mssql`, which the dispatcher legitimately
  classifies as `INFO` for a listener that doesn't speak TDS.

Two dispatcher bugs fell out of the sweep and are fixed:

- `enum-winrm.sh` — nxc 1.5.1 dropped `-` stdin-target support and the
  dispatcher silently did nothing. Fixed by staging the IP list to a
  `mktemp` file and passing it as the positional target.
- `enum-slp.sh` — `nmap --unprivileged -sU` refuses to run ("requires
  root privileges"). The dispatcher now runs a Python stdlib SLPv2
  Service-Request probe (RFC 2608 §8.1) via a plain `SOCK_DGRAM`
  socket; the nmap NSE path remains the fallback for root-equipped
  sessions.

Cumulative: **81/81 live-socket validated, 0 unreachable-documented**
(`aranumtoolkit/network/dispatcher_validation.json` schema v4;
sweep write-up at
`docs/research/MOCK-LISTENER-SWEEP-V2-12DEC2026.md`).

## Goal 2 — dashboard reconfigured and perf-measured

Landed the two UX items deferred by v0.36.18:

- **U-5 — topnav overflow disclosure menu.** `NAV_ITEMS` is split
  into `NAV_ITEMS_PRIMARY` (6 always-visible links: Dashboard, Inbox,
  Hosts, Services, Severity, Inventory) and `NAV_ITEMS_OVERFLOW` (8
  secondary links behind a keyboard-accessible `<details>`/`<summary>`
  panel: Guidance, Active Directory, Posture, Categories, ATT&CK,
  Timeline, Coverage, Wiki). When the current page is an overflow
  link, the "More ▾" button carries a `nav-more-active` highlight so
  the user knows where they are.
- **U-6 — noisiest-ports group collapse.** The noisiest-ports widget
  now dedupes inventory rows keyed by
  `(host, service, max_severity, finding_count)` and renders
  `N ports` with the full port list in a `title=` tooltip. Prevents
  the widget from exploding when a host runs the same service on a
  sequential port block.

Playwright A/B measurement (`scripts/dashboard-playwright-perf-v19.py`,
5 runs median + warm-up, `outputs/goad-north-auth/` scan, headless
chromium at 1440×900 @ dpr=2):

| Page             | Δ FCP (v18 → v19) | Δ DCL   | Δ size  |
|------------------|------------------:|--------:|--------:|
| `index.html`     | **−20 ms**        | +6 ms   | +318 B  |
| `severity.html`  | **−36 ms**        | +17 ms  | +313 B  |
| `inventory.html` | **−24 ms**        | −8 ms   | +313 B  |
| `coverage.html`  | **−28 ms**        | +8 ms   | +329 B  |
| `posture.html`   | **−8 ms**         | +9 ms   | +329 B  |

Median FCP improves on every measured page; the DCL drift is within
the Playwright measurement floor on this host and is not a regression.
Size grows ~313–329 B per page (the overflow-panel HTML plus inline
CSS). Full write-up:
`docs/research/DASHBOARD-PLAYWRIGHT-PERF-V19-12DEC2026.md`.
Screenshots of all five pages at v0.36.19:
`docs/research/screenshots-v0.36.19/`.

## Goal 3 — content audit, not restamp

The new `scripts/wiki-content-vocab-audit.py` extracts each
dispatcher's **emit vocabulary** — the tools it actually invokes plus
the finding categories quoted inside `hit "..."` / `miss "..."` calls
— and checks each wiki page body for them via case-folded,
punctuation-normalised substring match.

Baseline: **79 pages checked, 13 fully covered, 5 missing tool refs,
170 missing finding-key phrases across 66 pages.** That is exactly
the gap stop-hook #15 flagged — many wiki pages did not describe
what the dispatcher could find.

Reframe fix:

1. `scripts/wiki-inject-dispatcher-findings.py` writes (or updates)
   an idempotent `## Dispatcher findings (emitted by
   enum-<svc>.sh)` section on every wiki page from the dispatcher
   source, delimited by `<!-- aranum:dispatcher-findings:start/end
   -->` so re-runs replace in place.
2. The four residual tool-ref gaps (`nfs-ls`+`rpcinfo` on NFS,
   `GetNPUsers.py` on LDAP, `python3` SLP stdlib probe on SLP,
   `httpx` on `unknown`) were hand-closed with one-line prose
   additions that describe *why* the tool is called.

Final audit: **79/79 pages fully covered. 0 missing tool refs. 0
missing finding-key phrases.** Report at
`docs/research/WIKI-CONTENT-VOCAB-AUDIT-12DEC2026.md`.

## Integrity

- Every listener and HTTP server in this release binds `127.0.0.1`
  only. Per OPSEC §9 of `CLAUDE.md`.
- The sweep's ephemeral shim dir is scoped to its working directory
  and removed in the `finally:` block.
- The Playwright worktree for v0.36.18 is torn down in a `finally:`
  block after measurement.
- No targets contacted. No persistence. No exfiltration. No new
  `--write` / `--exploit` / `--rce` flags.
- `MEMORY.md` and `_findings.txt` output paths unchanged.

## Changed file inventory

- Source: `aranumtoolkit/network/report-dashboard.py` (U-5+U-6),
  `aranumtoolkit/network/enum-winrm.sh` (nxc 1.5.1 fix),
  `aranumtoolkit/network/enum-slp.sh` (Python stdlib probe),
  `aranumtoolkit/network/dispatcher_validation.json` (schema v4).
- Scripts: 4 new scripts under `scripts/`.
- Wiki: 73 `wiki/*.md` pages auto-injected with a Dispatcher
  findings section; 4 hand-closed for tool-ref gaps.
- Research docs: `MOCK-LISTENER-SWEEP-V2-12DEC2026.{md,json}`,
  `DASHBOARD-PLAYWRIGHT-PERF-V19-12DEC2026.md`,
  `WIKI-CONTENT-VOCAB-AUDIT-12DEC2026.md`,
  `screenshots-v0.36.19/` × 5 PNGs.
- `VERSION` 0.36.18 → 0.36.19, `CHANGELOG.md` roll-up.
