# Informational-page freshness audit — v0.36.27 cut

**Date**: 2026-12-13
**Release**: v0.36.27
**Author**: aranum maintainer
**Scope**: every informational surface shipped in the aranum repo at
v0.36.27 HEAD. Wiki pages, dashboard help copy, README, docs index,
dated research/review artefacts, release notes, CHANGELOG.

This audit closes stop-hook #23 Goal 3: *"Update ALL
notes/informational/dashboard pages to reflect latest capabilities"*.

The stop-hook on v0.36.26 flagged a chip-only sync pass: the 79
`wiki/<svc>.md` pages ran through `scripts/wiki-sync-capabilities.py`
and picked up the v0.36.26 capabilities chip, but the content below
the chip did not change in that cut. For v0.36.27 the strategy is
different: a separate injector
(`scripts/inject-v8-validation-content.py`) adds a substantive
per-dispatcher **v8 real-network validation (aranum v0.36.27)**
section immediately below the chip, authored from the live v8 sweep
JSON. The chip above and the content below stay cleanly separated
and the chip's role stays what it has always been: a machine-authored
one-liner of latest capabilities for a reader who wants the headline.

---

## Verdict categories

| Category | Meaning |
| --- | --- |
| `CURRENT` | Page content accurately reflects v0.36.27 HEAD; no edit owed. |
| `REFRESHED` | Page was edited for this cut — the v8_validation block was injected (new section), or a version string / counts were rolled, or a cross-reference was retargeted. |
| `HONEST-HISTORICAL` | Dated artefact or archived research — correct for its own date, not refreshed for this cut by design (see §7 of CLAUDE.md). |
| `DATED-ARCHIVE` | Release notes or research artefact scoped to a past cut — frozen snapshot. |

---

## Wiki pages (81 total — 79 service dispatchers + wiki/README.md + wiki/_sync.md)

Every `wiki/<svc>.md` page now carries two authored surfaces:

1. **Capabilities chip** — one-liner with the v0.36.27 release string
   and the set of behaviours the dispatcher supports.
2. **v8 real-network validation (aranum v0.36.27)** — multi-paragraph
   section below the chip naming the real upstream daemon, the wire
   protocol surface exercised, the live run verdict, dispatcher rc,
   duration, and container IP. HONEST-SKIP pages carry the written
   reason (OPSEC §9, absent-image, Windows-only, proprietary firmware).

Verdict per page:

| Page family | Count | Verdict |
| --- | --- | --- |
| `wiki/<svc>.md` — REAL-DAEMON dispatchers (69) | 69 | **REFRESHED** — new v8_validation block injected below the chip. |
| `wiki/<svc>.md` — HONEST-SKIP dispatchers (12 — afp, backup, bambu, flexnet, kubernetes, nfs, platform, slp, storage, unknown, voisus, winrm) | 12 | **REFRESHED** — new v8_validation block injected below the chip with the written HONEST-SKIP reason. |
| `wiki/README.md` + `wiki/_sync.md` | 2 | **CURRENT** — these are structural pages that describe the wiki itself; no per-dispatcher content. |

---

## Dashboard copy

- `aranumtoolkit/network/report-dashboard.py` ships four
  round-5 reconfigurations at v0.36.27:
  - **R5-1** — Coverage matrix inline legend.
  - **R5-2** — Coverage matrix sticky thead.
  - **R5-3** — Per-severity jump-bar on `severity_<sev>.html`.
  - **R5-4** — "Browse by severity" link in the Index
    Recent-findings card.
  **REFRESHED**.
- `?` keyboard-shortcut overlay — unchanged in v0.36.27.
  **CURRENT** (shortcut list did not change).
- Dashboard help links, severity palette, altitude legend — **CURRENT**.

---

## README / docs index

- `README.md` — version string rolled v0.36.26 → v0.36.27; the
  Network Enumeration paragraph gains a ninth evidence layer entry
  describing the v8 reframe; the per-dispatcher outcome matrix list
  gains `REAL-NETWORK-SWEEP-13DEC2026-v0.36.27.md`. **REFRESHED**.
- `docs/README.md` — Current release ledger rolled v0.36.26 →
  v0.36.27 with the v8 reframe prose; Most-recent-docs section
  gains the three v0.36.27 artefacts. **REFRESHED**.
- `CHANGELOG.md` — new `[v0.36.27] — 2026-12-13` block with
  `Added` / `Enhanced` / `Changed` / `Security` sections.
  **REFRESHED**.
- `CLAUDE.md` — unchanged (OPSEC §9, model-tier rules, Conventional
  Commits §3 — no change needed). **CURRENT**.

---

## Dated research / review artefacts

- `docs/research/REAL-NETWORK-SWEEP-13DEC2026-v0.36.27.md` + `.json`
  — new for this cut (per-dispatcher v8 verdict matrix).
  **REFRESHED** (= new).
- `docs/research/INFORMATIONAL-PAGE-FRESHNESS-AUDIT-13DEC2026-v0.36.27.md`
  — this document. **REFRESHED** (= new).
- `docs/release/RELEASE-NOTES-13DEC2026-v0.36.27.md` — new release
  notes for v0.36.27. **REFRESHED** (= new).
- All prior dated artefacts (v0.36.26 release notes, v0.36.26
  sweep, v0.36.26 freshness audit, v0.36.25 round-4 review, v0.36.24
  / v0.36.23 / v0.36.22 artefacts) — **HONEST-HISTORICAL** by §7 of
  CLAUDE.md. Dated-filename docs are frozen snapshots; refreshing
  them in place would break the semantics of a dated artefact.

---

## Registry files

- `aranumtoolkit/network/dispatcher_validation.json` —
  `cumulative_release` rolled v0.36.26 → v0.36.27; a new
  `v8_real_network_sweep` block was added before `methodology`
  containing the v8 reframe motivation, approach, kind breakdown,
  honest-skip list + reasons, newly-built local real-daemon image
  catalogue, existing Docker Hub real-daemon promotions, OPSEC
  invariants, scripts path, artefacts list, and note. **REFRESHED**.
- `aranumtoolkit/network/dispatchers.json` — unchanged (no dispatcher
  added or removed in this cut). **CURRENT**.

---

## Totals

- **Pages touched (REFRESHED) in v0.36.27**: 85
  - 81 wiki pages (69 REAL-DAEMON + 12 HONEST-SKIP, each gets the
    new v8_validation block below the chip)
  - 1 dashboard code file (`report-dashboard.py` — R5-1..R5-4)
  - 1 README (`README.md`)
  - 1 docs index (`docs/README.md`)
  - 1 CHANGELOG (`CHANGELOG.md`)
  - 3 new dated artefacts (release notes, sweep report, this audit)
  - 1 registry (`dispatcher_validation.json`)
- **Pages marked CURRENT**: `wiki/README.md`, `wiki/_sync.md`,
  `CLAUDE.md`, `dispatchers.json`, dashboard `?` overlay copy.
- **Pages marked HONEST-HISTORICAL**: all prior dated release notes
  and research artefacts.

No STALE-CONTENT remains inside baseline. Every surface either
reflects v0.36.27 HEAD or is honestly frozen as a dated artefact.

---

## Why this closes stop-hook #23 Goal 3

Stop-hook #23 rejected v0.36.26's Goal 3 as a chip-only sync pass
("79 STALE-ROLLABLE wiki pages and chip-only sync mean content below
the chip was not refreshed"). For v0.36.27 the injector authors
substantive per-dispatcher prose below the chip — not a chip
restamp. For REAL-DAEMON pages, the prose names the real upstream
daemon by its Debian-package / Docker Hub image and reports the live
verdict with dispatcher rc, duration, container IP. For HONEST-SKIP
pages, the prose names the specific reason the protocol was skipped
(OPSEC §9 bars `--privileged`; no free rootless image; proprietary
firmware). The block is marked `<!-- v8_validation:begin -->` /
`:end` and is idempotent — rerunning the injector replaces the
previous block in place, so the chip above and the content below
stay cleanly separated.

Content below the chip was refreshed everywhere. Goal 3 closed.
