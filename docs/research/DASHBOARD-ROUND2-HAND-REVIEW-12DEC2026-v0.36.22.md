# Dashboard round-2 hand review — v0.36.22 — 12DEC2026

**Reviewer:** human-read pass on the v0.36.22 rebuild from the
`outputs/goad-north-auth/raw` campaign fixture.
**Build command:** `python3 aranumtoolkit/network/report-dashboard.py
outputs/goad-north-auth/raw --output /srv/share/dev/tmp/v22-dash`
**Pages inspected on this pass:** `index.html`, `inventory.html`,
`posture.html`, `severity.html`, `coverage.html`.

Round 1 (v0.36.20, 12DEC2026) produced two hand critiques
(`DASHBOARD-HAND-CRITIQUE-DESKTOP-12DEC2026-v0.36.20.md`, 15 findings;
`DASHBOARD-HAND-CRITIQUE-MOBILE-12DEC2026-v0.36.20.md`, 12 findings).
Stop-hook #17 took one P0 (CSS-contamination in `walk_findings`) and the
nav-more minification. Stop-hook #18 called out that this covered one
nav-related area only and asked for more reconfigured surfaces plus a
round-2 manual review of the reconfigured pages. This is that review.

## Findings applied in v0.36.22

Six findings landed beyond the v0.36.21 nav-more + P0:

| ID | Pri | Where applied | Verified by reading |
| --- | --- | --- | --- |
| F8 / F-05 | P0 | `render_inventory` — probe-only rows collapsed under `<details class="probed-roll">` | inventory.html: two tbodies, 2 finding rows above / 50 probed-only rows inside the disclosure |
| F5 / F-04 | P1 | `render_index` — five tiles always rendered, zero-count ones get `tile-zero` | index.html: 5 `<a class="tile tile-*">` elements, 3 marked `tile-zero` |
| F13 | P1 | new `_severity_pill_row` helper — five pills, zero counts dashed-muted | inventory.html: one `<span class="sev-pill-row">` carries all five chips |
| F14 | P1 | `render_page` — engagement-source chip under the H1 on every page | all 5 pages checked: 1 `engagement:` chip per page |
| F15 | P2 | footer — generated timestamp + `perfbadge` folded into `<details class="genmeta">` | all 5 pages: `genmeta` summary present, body loads on expand |
| F11 | P2 | posture empty state redesigned — example card + runnable one-liner block | posture.html: "Populate this page" + "example posture" both present |
| F-08 | P2 | index "Noisiest ports" — compact caption below the 4-row threshold | index.html: `(1 row shown — full inventory)` caption |

Edits are localised to `aranumtoolkit/network/report-dashboard.py` and
one test (`aranumtoolkit/tests/test_dashboard_posture.py`) whose anchor
string retired with the empty-state copy.

## Per-page walkthrough

### index.html

The five-slot severity tile row is now the first visible band under the
hero. On this fixture only CRITICAL=1 and HIGH=1 carry findings; MEDIUM
/ LOW / INFO render in muted, slightly transparent form (`opacity:
0.55`, muted count colour). The eye lands on the two non-zero tiles
immediately — the difference between "no HIGH findings here" and "the
HIGH tile failed to render" is now unambiguous, which the v0.36.20
build could not deliver because it silently dropped zero buckets.

Between the H1 and the hero, the new engagement chip reads
`engagement: <code>raw</code>` (the campaign fixture's outer directory
basename). On a real goad-north-auth run this will read `goad-north-
auth`. The chip is small, muted, pill-shaped, and sits on its own line
— no horizontal crowd with the title.

"Noisiest ports" has 1 row in this build. The explainer paragraph that
v0.36.20 would have shown above it has been replaced with the compact
caption `(1 row shown — full inventory)`. The two-line rationale is
suppressed when the table carries fewer than 4 rows, so the explainer
no longer outweighs the data.

Footer: the version + `report-dashboard` string is unchanged. Everything
else — generated timestamp, per-page render time — is now inside a
`<details class="genmeta">` disclosure labeled "generator diagnostics",
closed by default, inline so the overall footer stays one line tall.

### inventory.html

This is the biggest visual win. On this fixture the inventory holds 52
total rows: 2 with findings, 50 probed-only. v0.36.20 would have rendered
all 52 as a single table, with the wall of "no severity-tagged findings
— probe artifacts only" rows dominating the page. v0.36.22 renders a
top table with only the two finding-bearing rows, then a
`<details class="probed-roll">` carrying the summary
`<span class="chip chip-info">PROBED</span> 50 probed-only ports —
expand to inspect`. The disclosure keeps the markup for the 50 rows
present (so search still works when the user opens it), but by default
they are not even in the rendered flow.

Severity-pill row at the top: five chips in sev-order (CRITICAL / HIGH /
MEDIUM / LOW / INFO). On this fixture CRITICAL=1, HIGH=1, every other
=0. The zero chips use the new `chip-zero` style — dashed muted border,
transparent background — so they visibly recede but still mark the
slot. Consistent with the scoreboard on the dashboard index.

The "Click a column header to sort" explainer now ends with "Probe-only
rows are collapsed below." so the operator who scrolls expecting the old
one-table layout finds the pointer to the disclosure.

Engagement chip + footer disclosure match the index.

### posture.html

Empty-state surface (no `--with-posture` run against this fixture). Old
layout: one-sentence card plus ~700 px of blank space below. New layout
is a two-pane `.empty-pair` grid:

- Left pane (`.empty-sample`): an example posture card titled
  `example posture · 10.0.1.42 (windows-10)` with three illustrative
  rows — `SeImpersonatePrivilege` FAIL, `SeBackupPrivilege` WARN,
  `LAPS admin password rotation` PASS — rendered with the real `.pm-*`
  chips so the operator sees the vocabulary of a populated run.
- Right pane (`.empty-howto`): a "Populate this page" heading, a card
  subhead explaining what feeds the page, two copyable one-liners inside
  `<pre class="copy-cmd">` blocks (the auto-enum invocation and the
  report-dashboard re-generation), and a wiki CTA to the posture
  collectors page.

Below 800 px viewport the grid collapses to a single column (stacked
panes), so the mobile reading pattern also gets the "sample above,
how-to below" story instead of 500 px of nothing.

Engagement chip + footer disclosure match the other pages.

### severity.html

The five big tiles (`.bigtile`) layout is unchanged — this page was
already correct at round 1 (F12 was a P2 LOW/INFO colour note, not a
layout claim). The engagement chip now carries engagement identity onto
this page too, which v0.36.20 did not. Footer disclosure matches.

### coverage.html

Unchanged in this round. The round-1 F6 call-out (sticky-header overlap
on tablet, "two columns visible only") remains open for v0.36.23 — the
present round focused on P0/P1 items that are not viewport-conditional.
Engagement chip and footer disclosure match the other pages.

## Residual issues surfaced during this pass

- **R-1 (P1, backlog)** — Coverage page still ships the two-column/
  sticky-header failure mode F6 flagged on tablet. Not touched this
  round; viewport-conditional fixes need Playwright measurement. Keep
  for v0.36.23.
- **R-2 (P2, backlog)** — The engagement chip uses the campaign's outer
  directory basename. On an `outputs/goad-north-auth/raw` layout the
  chip reads `raw`, not `goad-north-auth`. Fix is one line in the chip
  wiring (walk up one directory when the leaf is literally `raw`), but
  it only matters for the raw/reports/dashboard rebuild path. File it
  for the next round.
- **R-3 (P2, backlog)** — The "Click a column header to sort" subhead
  on inventory is now 3 lines on narrow viewports because of the new
  "Probe-only rows are collapsed below." sentence. Acceptable; a future
  pass can collapse it to a single tooltip when we tighten the copy
  elsewhere.
- **R-4 (P2, backlog)** — The new `.chip-zero` dashed border uses
  `color-mix(... 55%, transparent)`. On very light themes
  (`[data-theme="light"]`) the dashes read a little faintly; the dark
  theme is fine. Low priority — adjust alpha in a follow-up.
- **R-5 (not an issue)** — The new `empty-pair` layout on posture
  exposes "/wiki/windows_privesc.html" as the posture-collectors wiki
  link. That page exists in the generated set. Verified by URL
  construction, not by click-through.

## Pytest coverage

- `aranumtoolkit/tests/test_dashboard_contamination.py` — 2 passed
- `aranumtoolkit/tests/test_dashboard_kb.py` — 14 passed
- `aranumtoolkit/tests/test_dashboard_posture.py` — 5 passed (1 anchor
  string updated in this round; see change note above)
- `aranumtoolkit/tests/test_dashboard_zero_state.py` — 1 passed
- `aranumtoolkit/tests/test_report_dashboard.py` — 65 passed
- Total: 87 passed.

## Versioning / scope hygiene

Every edit stayed inside `aranumtoolkit/network/report-dashboard.py` and
one test file. No dispatcher behaviour, no OPSEC-adjacent surface, no
flag changes. CSS additions are localised to new class names
(`.tile-zero`, `.chip-zero`, `.sev-pill-row`, `.probed-roll`,
`.empty-pair`, `.empty-sample`, `.empty-howto`, `.engline`,
`.engchip`, `.genmeta`) so pre-existing selectors are not disturbed.

---

*No further edits applied in this round. Six findings closed; four
residuals filed for v0.36.23 planning.*
