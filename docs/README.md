# aranum — top-level docs index

Living docs that ship outside the codebase. Dated artifacts per
`CLAUDE.md` §7 (`<TYPE>-<NNN>-<DDMONYYYY>-<slug>.md`). Newest-first
within each section.

Design-level docs (ADR / REVIEW / ROADMAP / TESTPLAN / SCHEMA) that are
scoped to the toolkit library itself live under
[`aranumtoolkit/docs/`](../aranumtoolkit/docs/README.md). This folder
(`docs/`) is for engagement-level artifacts: plans, campaign outputs,
audits, release notes, and gap analyses that span the whole repo.

## Sections

| Folder | Purpose | Index |
|---|---|---|
| [`adr/`](./adr/) | Repo-wide architecture decision records (release-cut, cross-cutting policy) | – |
| [`plans/`](./plans/) | Feature-plan documents (PLAN-NNN) and sprint plans | – |
| [`release/`](./release/) | Release notes for cuts that ship with a written note (not all do; CHANGELOG is the authoritative release ledger) | – |
| [`research/`](./research/) | Gap analyses, implementation research, review sprints | – |
| [`review/`](./review/) | Audits, validation campaigns, dispatcher matrices, UX reviews, peer reviews | – |
| [`test-strategy/`](./test-strategy/) | Test strategy / coverage planning docs | – |

## Current release ledger

See [`../CHANGELOG.md`](../CHANGELOG.md). Latest cut: **v0.36.19 —
2026-12-12** (mock-listener sweep **v2** binds on each dispatcher's
hardcoded nmap port + ships a Python `ike-scan` shim; two dispatcher
bugs fixed on the way — `enum-winrm.sh` nxc 1.5.1 target handling
and `enum-slp.sh` Python stdlib SLPv2 probe for non-root; **81 / 81
dispatchers (100%) now carry live-socket evidence; 0
unreachable-documented**; dashboard U-5 topnav overflow + U-6
noisiest-ports collapse landed with Playwright-measured median FCP
drops on 5/5 pages; wiki content vocabulary audit at 79/79 clean;
stop-hook #15 closure).

## Most recent docs (2026-12-12)

- [`release/RELEASE-NOTES-12DEC2026-v0.36.19.md`](./release/RELEASE-NOTES-12DEC2026-v0.36.19.md) — v0.36.19 stop-hook #15 closure (mock-listener sweep v2 + nav overflow + noisiest-ports collapse + wiki content audit).
- [`research/MOCK-LISTENER-SWEEP-V2-12DEC2026.md`](./research/MOCK-LISTENER-SWEEP-V2-12DEC2026.md) — 18-dispatcher v2 outcome table (16 MOCK-REACHED-CLEAN + 1 MOCK-LIVE-FINDING + 1 MOCK-LIVE-INFO).
- [`research/DASHBOARD-PLAYWRIGHT-PERF-V19-12DEC2026.md`](./research/DASHBOARD-PLAYWRIGHT-PERF-V19-12DEC2026.md) — A/B median DCL / FCP / encoded-body-size, v0.36.18 → v0.36.19 across 5 canonical pages.
- [`research/WIKI-CONTENT-VOCAB-AUDIT-12DEC2026.md`](./research/WIKI-CONTENT-VOCAB-AUDIT-12DEC2026.md) — 79/79-clean content audit, dispatcher-grounded, 0 gaps.
- [`release/RELEASE-NOTES-12DEC2026-v0.36.18.md`](./release/RELEASE-NOTES-12DEC2026-v0.36.18.md) — v0.36.18 mock-listener sweep + dashboard UX audit + STALE-REF fixes.
- [`research/MOCK-LISTENER-SWEEP-12DEC2026.md`](./research/MOCK-LISTENER-SWEEP-12DEC2026.md) — 18-dispatcher per-row outcome table against plain Python TCP/UDP listeners on 127.0.0.1 (0 crashes).
- [`review/DASHBOARD-UX-AUDIT-12DEC2026.md`](./review/DASHBOARD-UX-AUDIT-12DEC2026.md) — v0.36.18 substantive dashboard UX audit (6 findings prioritised, 3 landed, 2 confirmed-in-place, 2 tracked for v0.36.19).
- [`release/RELEASE-NOTES-12DEC2026-v0.36.17.md`](./release/RELEASE-NOTES-12DEC2026-v0.36.17.md) — v0.36.17 real-daemon live validation + full wiki pass.
- [`research/REAL-DAEMON-SWEEP-12DEC2026.md`](./research/REAL-DAEMON-SWEEP-12DEC2026.md) — 17-dispatcher per-row outcome table against real Docker-backed daemons on 127.0.0.1.

## Most recent docs (2026-12-11, current sprint)

- [`review/DASHBOARD-UX-AUDIT-11DEC2026.md`](./review/DASHBOARD-UX-AUDIT-11DEC2026.md) — dashboard UX audit, 24 findings. Quickwins landed in v0.35.6; H-1/H-2/H-3/H-5/H-6/M-13 are tracked as follow-on sprint items.
- [`review/DISPATCHER-VALIDATION-MATRIX-11DEC2026.md`](./review/DISPATCHER-VALIDATION-MATRIX-11DEC2026.md) — v0.35.6 dispatcher validation delta. rsync upgrades CONTRACT + deferred → LIVE-CONTAINER; enum-dns / enum-http re-validated under the new throughput path.

## Recently dated (2026-12-10)

- [`review/DASHBOARD-VALIDATION-10DEC2026-aranum.md`](./review/DASHBOARD-VALIDATION-10DEC2026-aranum.md) — headless-browser dashboard validation (209-page sweep, 4 defect classes, v0.35.5 fixes).
- [`review/DISPATCHER-VALIDATION-MATRIX-10DEC2026.md`](./review/DISPATCHER-VALIDATION-MATRIX-10DEC2026.md) — the canonical per-dispatcher validation matrix (v0.35.3→v0.35.4). The 11DEC2026 file is a delta log; apply it against this 10DEC2026 table for the current state.
- [`review/VALIDATION-10DEC2026-aranum-live-checkout.md`](./review/VALIDATION-10DEC2026-aranum-live-checkout.md) — live-fire checkout notes from the 10-11DEC campaign.

## Finding more

- Within each subfolder, docs are dated (YYYY or DDMONYYYY); sort by date for newest.
- `test-strategy/` carries evolving coverage planning — rare, heavy; read when touching test design.
- Historical release notes (v0.34.x and earlier) live in `release/`; v0.35.x releases are CHANGELOG-only.
