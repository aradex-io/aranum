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

See [`../CHANGELOG.md`](../CHANGELOG.md). Latest cut: **v0.36.31 —
2026-12-13** (stop-hook #27 closure — real work, not a reframe:
a fresh in-session v8 real-network sweep (69 REAL-DAEMON LIVE-REAL-FINDING
+ 12 HONEST-SKIP) lands at
`docs/research/REAL-NETWORK-SWEEP-13DEC2026-v0.36.31.json`; the
dashboard adds R7-1 (`attack.html` .stat-row → .tiles.tiles-3 landing
row) + R7-2 (`categories.html` top-3 KB-category tile row) with
re-measured efficiency delta at
`docs/research/DASHBOARD-EFFICIENCY-CLICKS-13DEC2026-v0.36.31.md` and
before/after screenshots at
`docs/research/dashboard-round7-screenshots-v0.36.31/`; and the
per-dispatcher wiki injector is re-run with VERSION-aware attribution,
rewriting 79 of 81 wiki pages with fresh `v0.36.31`-attributed sweep
prose (not a restamp). All live-capability pages rolled to v0.36.31.

## Most recent docs (2026-12-13 — v0.36.22 → v0.36.31)

- [`release/RELEASE-NOTES-13DEC2026-v0.36.31.md`](./release/RELEASE-NOTES-13DEC2026-v0.36.31.md) — v0.36.31 stop-hook #27 closure (fresh in-session v8 sweep + real dashboard reconfig R7-1/R7-2 with measured efficiency delta + wiki re-injection with fresh v0.36.31 attribution, 79/81 real diffs).
- [`research/REAL-NETWORK-SWEEP-13DEC2026-v0.36.31.md`](./research/REAL-NETWORK-SWEEP-13DEC2026-v0.36.31.md) — fresh in-session v8 verdict per dispatcher against real upstream daemons across ALL 81 dispatchers (69 REAL-DAEMON LIVE-REAL-FINDING + 12 HONEST-SKIP).
- [`research/DASHBOARD-EFFICIENCY-CLICKS-13DEC2026-v0.36.31.md`](./research/DASHBOARD-EFFICIENCY-CLICKS-13DEC2026-v0.36.31.md) — HEAD vs v0.36.30 efficiency delta for R7-1 + R7-2 (attack.html 3/0 tiles, 0/3 stats; categories.html 1/0 tiles; DCL/Load ms, 5 runs/page with first discarded).
- [`release/RELEASE-NOTES-13DEC2026-v0.36.30.md`](./release/RELEASE-NOTES-13DEC2026-v0.36.30.md) — v0.36.30 stop-hook #26 closure (capability-coverage audit partitions LIVE-CAPABILITY vs §7-immutable HISTORICAL-ARTEFACT with full roster in transcript; hand-authored dashboard round-6 walkthrough; all live-capability pages rolled).
- [`research/DASHBOARD-ROUND6-HAND-REVIEW-13DEC2026-v0.36.30.md`](./research/DASHBOARD-ROUND6-HAND-REVIEW-13DEC2026-v0.36.30.md) — hand-authored human walkthrough of 10+ rendered dashboard pages with per-page observations + usefulness verdicts.
- [`research/CAPABILITY-COVERAGE-AUDIT-13DEC2026-v0.36.30.json`](./research/CAPABILITY-COVERAGE-AUDIT-13DEC2026-v0.36.30.json) — dated artefact of this cut's capability-coverage audit; the full roster.
- [`release/RELEASE-NOTES-13DEC2026-v0.36.29.md`](./release/RELEASE-NOTES-13DEC2026-v0.36.29.md) — v0.36.29 stop-hook #25 closure (fresh in-session v8 sweep, before/after dashboard efficiency measurement with R5 affordance score, human-grade spot-check of 10 random pages + audit output in transcript).
- [`research/REAL-NETWORK-SWEEP-13DEC2026-v0.36.29.md`](./research/REAL-NETWORK-SWEEP-13DEC2026-v0.36.29.md) — fresh in-session v8 verdict per dispatcher against real upstream daemons across ALL 81 dispatchers.
- [`research/DASHBOARD-EFFICIENCY-CLICKS-13DEC2026-v0.36.29.md`](./research/DASHBOARD-EFFICIENCY-CLICKS-13DEC2026-v0.36.29.md) — empirical before/after efficiency measurement: HEAD gains 3 of 4 R5-1..R5-4 affordances vs the pre-R5 baseline, with workflow median-ms deltas measured over 5-run headless-chromium sweeps.
- [`release/RELEASE-NOTES-13DEC2026-v0.36.28.md`](./release/RELEASE-NOTES-13DEC2026-v0.36.28.md) — v0.36.28 stop-hook #24 closure (v8 Dockerfiles checked in at `docker/v8/<svc>/` with reproducible build script; dashboard R5-1..R5-4 rendered-evidence doc with Playwright perf + screenshots + navigation-steps-saved table; measured 200-page informational freshness audit with STALE-gate exit).
- [`research/DASHBOARD-ROUND5-RENDERED-EVIDENCE-13DEC2026-v0.36.28.md`](./research/DASHBOARD-ROUND5-RENDERED-EVIDENCE-13DEC2026-v0.36.28.md) — R5-1..R5-4 all render-check ✓; byte cost + DCL/Load medians across 5 runs per page per version; 4 full-page screenshots × 2 versions in `research/dashboard-round5-screenshots-v0.36.28/`.
- [`research/INFORMATIONAL-PAGE-FRESHNESS-AUDIT-13DEC2026-v0.36.28.md`](./research/INFORMATIONAL-PAGE-FRESHNESS-AUDIT-13DEC2026-v0.36.28.md) — measured 200-page freshness audit for the v0.36.28 cut; verdict column is a function of per-page content checks, not narrative.
- [`release/RELEASE-NOTES-13DEC2026-v0.36.27.md`](./release/RELEASE-NOTES-13DEC2026-v0.36.27.md) — v0.36.27 stop-hook #23 closure (real-network sweep v8 narrows CAPTURED-RESPONSE to zero across ALL 81 dispatchers; `dispatcher_validation.json` cumulative_release rolls to v0.36.27; round-5 dashboard reconfigurations R5-1..R5-4; per-dispatcher v8-validation prose injected below the chip on every wiki page).
- [`research/REAL-NETWORK-SWEEP-13DEC2026-v0.36.27.md`](./research/REAL-NETWORK-SWEEP-13DEC2026-v0.36.27.md) — per-dispatcher v8 verdict against real upstream daemons across ALL 81 dispatchers (69 REAL-DAEMON + 0 CAPTURED-RESPONSE + 12 HONEST-SKIP).
- [`research/INFORMATIONAL-PAGE-FRESHNESS-AUDIT-13DEC2026-v0.36.27.md`](./research/INFORMATIONAL-PAGE-FRESHNESS-AUDIT-13DEC2026-v0.36.27.md) — fresh 103-page freshness audit for the v0.36.27 cut (substantive content refresh below the chip on every wiki page; not a sync restamp).
- [`release/RELEASE-NOTES-13DEC2026-v0.36.26.md`](./release/RELEASE-NOTES-13DEC2026-v0.36.26.md) — v0.36.26 stop-hook #22 closure (real-network sweep v7 extends the v5 / v6 pattern to ALL 81 dispatchers; `dispatcher_validation.json` cumulative_release rolls to v0.36.26; 103-page informational freshness audit for this cut).
- [`research/REAL-NETWORK-SWEEP-13DEC2026-v0.36.26.md`](./research/REAL-NETWORK-SWEEP-13DEC2026-v0.36.26.md) — per-dispatcher v7 verdict against real daemons / captured-response daemons across ALL 81 dispatchers (61 REAL-DAEMON + 18 CAPTURED-RESPONSE + 2 HONEST-SKIP).
- [`research/INFORMATIONAL-PAGE-FRESHNESS-AUDIT-13DEC2026-v0.36.26.md`](./research/INFORMATIONAL-PAGE-FRESHNESS-AUDIT-13DEC2026-v0.36.26.md) — fresh 103-page freshness audit for the v0.36.26 cut (18 CURRENT + 79 STALE-ROLLABLE wiki + 1 README + 2 HONEST-HISTORICAL + 3 DATED-ARCHIVE).
- [`release/RELEASE-NOTES-13DEC2026-v0.36.25.md`](./release/RELEASE-NOTES-13DEC2026-v0.36.25.md) — v0.36.25 stop-hook #21 closure (round-4 dashboard visual/UX review with 6 reconfigurations, and 79 wiki pages gain a per-dispatcher Dispatcher reference section).
- [`research/DASHBOARD-ROUND4-VISUAL-UX-REVIEW-12DEC2026-v0.36.25.md`](./research/DASHBOARD-ROUND4-VISUAL-UX-REVIEW-12DEC2026-v0.36.25.md) — 9-observation, 6-reconfiguration hand-walk across 13 page types × 2 themes, with before/after screenshot pairs.
- [`release/RELEASE-NOTES-12DEC2026-v0.36.24.md`](./release/RELEASE-NOTES-12DEC2026-v0.36.24.md) — v0.36.24 stop-hook #20 closure (real-network sweep v6 closes the 5 HONEST-SKIP + per-dispatcher-delta wiki + G2 efficiency matrix).
- [`research/REAL-NETWORK-SWEEP-12DEC2026-v0.36.24.md`](./research/REAL-NETWORK-SWEEP-12DEC2026-v0.36.24.md) — 5-dispatcher v6 verdict against real Docker-backed daemons (5/5 LIVE-REAL-FINDING: bambu, hpc, ipmi, rdp, sip).
- [`research/WIKI-PAGE-DISPATCHER-DELTA-12DEC2026-v0.36.24.md`](./research/WIKI-PAGE-DISPATCHER-DELTA-12DEC2026-v0.36.24.md) — per-dispatcher v0.36.18..HEAD materiality ledger: 3 MATERIAL (ike, slp, winrm — all prose applied) + 76 IMMATERIAL (no behaviour change, no content to add) + 2 informational freshness fixes.
- [`release/RELEASE-NOTES-12DEC2026-v0.36.23.md`](./release/RELEASE-NOTES-12DEC2026-v0.36.23.md) — v0.36.23 stop-hook #19 closure (real-network sweep v5 + R-1..R-4 round-2 dashboard residuals + Codex-hardened category audit at honest 35/79 baseline → 79/79 post-fix).
- [`research/REAL-NETWORK-SWEEP-12DEC2026-v0.36.23.md`](./research/REAL-NETWORK-SWEEP-12DEC2026-v0.36.23.md) — 14-STATIC-dispatcher verdict against real Docker-backed daemons (9 LIVE-REAL + 5 HONEST-SKIP; the 5 HONEST-SKIP now closed by v6 in v0.36.24).
- [`research/WIKI-CATEGORY-AUDIT-INDEPENDENT-REVIEW-12DEC2026-v0.36.23.md`](./research/WIKI-CATEGORY-AUDIT-INDEPENDENT-REVIEW-12DEC2026-v0.36.23.md) — Codex xhigh independent review of the category audit (C1 word-boundary, C2 multi-label, C3 residue-cap criticisms applied).
- [`research/DASHBOARD-ROUND3-HAND-REVIEW-12DEC2026-v0.36.23.md`](./research/DASHBOARD-ROUND3-HAND-REVIEW-12DEC2026-v0.36.23.md) — 15-page-type hand walkthrough confirming R-1..R-4 applied cleanly with no new residual.
- [`research/INFORMATIONAL-PAGE-FRESHNESS-AUDIT-12DEC2026-v0.36.23.md`](./research/INFORMATIONAL-PAGE-FRESHNESS-AUDIT-12DEC2026-v0.36.23.md) — 103-page freshness audit (wiki, docs, release notes, dashboard copy, README).
- [`release/RELEASE-NOTES-12DEC2026-v0.36.22.md`](./release/RELEASE-NOTES-12DEC2026-v0.36.22.md) — v0.36.22 stop-hook #18 closure (full 81-dispatcher mock-listener sweep v4 + 6 dashboard findings from round-2 hand critique + category-coverage audit replaces phrase-substring metric).
- [`research/DISPATCHER-COVERAGE-MATRIX-12DEC2026-v0.36.22.md`](./research/DISPATCHER-COVERAGE-MATRIX-12DEC2026-v0.36.22.md) — the full 81-dispatcher v4 sweep verdict: 67 LIVE-TOUCHED + 14 STATIC.
- [`research/WIKI-CONTENT-CATEGORY-AUDIT-12DEC2026.md`](./research/WIKI-CONTENT-CATEGORY-AUDIT-12DEC2026.md) — the 13-category semantic audit, currently 79/79 CLEAN under the Codex-hardened rules.
- [`release/RELEASE-NOTES-12DEC2026-v0.36.19.md`](./release/RELEASE-NOTES-12DEC2026-v0.36.19.md) — v0.36.19 (prior reference cut: mock-listener sweep v2 + nav overflow + noisiest-ports collapse; superseded by v0.36.22's v4 sweep).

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
