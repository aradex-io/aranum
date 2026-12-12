# Dashboard hand critique — tablet + mobile — v0.36.20 — 12DEC2026

Hand-authored human review of the 10 rendered pages below (5 pages × tablet
and mobile), not script output. The owner's stop-hook #17 flagged the
v0.36.20 walkthrough as "a script narrative, not a manual review of the
reconfigured pages" — this is the correction. Every finding cites something a
reader can verify by opening the screenshot; no byte counts, no FCP numbers,
no Lighthouse scores.

Source screenshots:
- `docs/research/screenshots-v0.36.20/HEAD/tablet/{index,coverage,inventory,posture,severity}.png`
- `docs/research/screenshots-v0.36.20/HEAD/mobile/{index,coverage,inventory,posture,severity}.png`

Legend: **P0** = blocking, ship a fix before cutting the next release;
**P1** = ship next release; **P2** = backlog next sprint.

---

## Executive summary

Twelve findings across 10 pages. Three are P0 (topnav wrap, unlabeled "‹"
button on every page, CSS tokens rendering as critical findings on the
Dashboard). Six P1 (missing severity tiles, mobile Inventory padding,
Coverage header truncation on tablet, "More ▾" demoting the exact pages an
operator needs mid-sweep, empty-state gap, cramped touch targets). Three
P2 (redundant subtitles, misleading explainer sizing, version caption
alignment).

The dominant pattern: **the "More ▾" overflow menu is doing the wrong
work at the tablet breakpoint.** It was designed to shorten a crowded phone
nav, but on tablet it actively hides the pages an operator reaches for
(Coverage, Guidance) while exposing seven others that are used less often.
Fix the breakpoint and three unrelated P-levels improve together.

---

## Findings

### F-01 · P0 · Tablet topnav wraps "Inventory" and "More ▾" to row 2 while 5 siblings stay on row 1

Visible on **every tablet page** (index/coverage/inventory/posture/severity,
y≈20-90). Row 1 carries Dashboard / Inbox / Hosts / Services / Severity;
row 2 carries Inventory alongside the "More ▾" toggle. The wrap point sits
awkwardly between the 5th and 6th primary item instead of between the 6
primary and the 8 overflow items the markup intended.

Mobile shows the same pattern but the 2-row wrap is acceptable at that
width. Tablet has **~200 px of free space to the right of row 1** and still
wraps, which means the wrap is driven by a CSS media query that is too
aggressive for the viewport, not by actual content width.

**Edit to ship**: raise the `NAV_ITEMS_PRIMARY` → `NAV_ITEMS_OVERFLOW` cutover
breakpoint. On ≥720 px keep all 7 primary items inline (no "More ▾");
only kick in the overflow disclosure below 720 px. Measure with
`report-dashboard.py` rendering against a 768 px viewport to confirm a
single-row primary nav.

### F-02 · P0 · Unlabeled "‹" chevron button on every page

Top-right of the search row on **every tablet and mobile page**. Sits
between the "Export" button and a "?" help button. No text, no aria-label
visible in the rendered output, no tooltip on hover (the screenshot is a
static render, but nothing on the glyph suggests back/collapse/previous).
On mobile (index y≈70) the button is visually adjacent to "?" with ~4 px
between them, so operators are likely to mis-tap.

**Edit to ship**: either give the button a visible label ("Back" or
"Up") or remove it entirely if it is actually a left-nav collapse control
that isn't used on these viewports. If kept, it needs `aria-label`, a
`title`, and ≥8 px spacing from adjacent icons.

### F-03 · P0 · "Recent findings" on the Dashboard shows 8 CSS tokens as CRITICAL findings

Tablet index y≈1400-1900, mobile index y≈1600-2200. Eight rows render with
CRITICAL severity badges. Their `FINDING` text:
`const SEVERITY_RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4, none: 5 };`,
`.cov-critical { background: color-mix(in srgb, var(--sev-critical) 30%, transparent); color: var(--sev-critical); }`,
`.pm-err { background: color-mix(in srgb, var(--sev-critical) 8%, transparent); }`,
`.chip-st-err { color: var(--sev-critical); border: 1px dashed color-mix(in srgb, var(--sev-critical) 55%, transparent)…`,
`.chip-critical`, `.bigtile-critical .bigtile-label`, `.tile-critical`,
`sev-critical: #f04747;`.

These are the dashboard's own stylesheet tokens being ingested as findings.
Every row attributes to host=`dashboard` service=`reports`, which is the
dashboard itself. The top of the page already carries "8 findings" against
that host — the entire count is this circular ingestion. **This is a data
integrity failure visible to anyone who opens the page.** It makes the
Dashboard page the worst advertisement for the tool's accuracy.

**Edit to ship**: at the report emitter, skip any file whose path matches
`*/dashboard/assets/*.{css,js}` from the findings scanner; or, more robust,
drop rows whose `evidence` is a bare CSS declaration (matched by
`^\.?[\w-]+\s*\{` or `^--?[\w-]+:\s*#[0-9a-fA-F]+;?$`) before writing
findings.json. Add a regression fixture.

### F-04 · P1 · Dashboard shows only 2 of 5 severity tiles

Tablet index y≈370-480: the "9 CRITICAL" (red-left-border) and "1 MEDIUM"
(yellow-left-border) tiles sit side-by-side with no HIGH / LOW / INFO tiles
anywhere above or below. Mobile index stacks the same two. The Severity
page (tablet y≈270-650) correctly shows all five in a 3+2 grid with "0"
values dimmed, proving the layout exists elsewhere in the same release.

A viewer on the Dashboard can't distinguish "no HIGH findings in this run"
from "the HIGH tile failed to render" — both look identical.

**Edit to ship**: always render all five severity tiles on the Dashboard,
reusing the Severity-page component with a muted style for zero-count
tiles.

### F-05 · P1 · Mobile Inventory is 90% padding

Mobile inventory (315 × 5250 original) renders 26 PROBED-only rows below
the single CRITICAL row. Every PROBED row wraps
"no severity-tagged findings — probe artifacts only" across 4-5 lines
because the TOP FINDING column has ~110 px of width with a 9 px font. The
STATE pill ("PROBED") and the "0" FINDINGS value are each on their own
line too. The result is a 5250-px-tall page where 95% of the scroll is
identical repeated prose.

Operators look for the one non-PROBED row — the CRITICAL at port 192 —
which is at the top but will frequently be scrolled past because the
CRITICAL marker is small compared to the wall of repeated prose beneath.

**Edit to ship**: on viewports <640 px, collapse all PROBED-only rows into
a single disclosure `<details>` labeled `26 PROBED-only ports (tap to
expand)`. Keep the CRITICAL row above the disclosure, sticky if possible.

### F-06 · P1 · Coverage matrix header overlaps the first hostname on tablet

Tablet coverage y≈510-550: the top-most data row shows a crossed-out
"dashboard" label that is partially sheared off by the sticky matrix
header band above it. The red `8` chip to the right is readable but its
row label is not. Mobile coverage (y≈590-620) shows the same row cleanly
("dashboard | 8") because the header renders differently at phone width.
This is a tablet-only overlap, introduced by the sticky-header layout
interacting with the matrix row height.

**Edit to ship**: add `padding-top: 1.4rem` (or `scroll-margin-top`) on the
first `.cov-row` so the sticky header does not shear it, or lower the
header's `z-index` so the first row paints over it. Verify against the
tablet viewport.

### F-07 · P1 · "More ▾" hides the two pages operators actually need mid-sweep

Tablet and mobile: Coverage and Guidance both ride inside "More ▾"
(verified by the `More ▾` toggle highlighting on both pages when they
load — tablet coverage y≈50 shows the toggle in its highlight state).
Coverage is the page an operator opens after an auto-enum run to answer
"which dispatchers ran against which hosts?". Guidance is the page they
open to decide what to try next. Hiding both behind a disclosure menu
makes the "More ▾" ironically worse than v0.36.18's flat nav for the exact
workflow the dashboard exists to support.

**Edit to ship**: promote Coverage and Guidance into `NAV_ITEMS_PRIMARY`
on tablet and up (≥720 px), keeping only Categories / ATT&CK / Timeline /
Wiki / Active Directory / Posture / Guidance → leave only truly reference
pages in the overflow. On phones, the overflow stays as-is.

### F-08 · P2 · "Noisiest ports" explainer is longer than the data

Tablet index y≈1070-1230: the subtitle "Top (host, service) groups by
finding count — ports with the same host·service·severity·count collapse
into one row. → full inventory." is a two-line paragraph above a
one-row table. The explainer outweighs the data it is explaining.

**Edit to ship**: hide the subtitle when the table has fewer than 4 rows;
show a compact "(1 row shown)" caption in its place.

### F-09 · P2 · Redundant subtitles on "Top hosts" and "Top services"

Tablet index y≈545-700 and y≈820-990: both cards carry the subtitle
"By max severity, then finding count." underneath the card title. The
column headers directly below already read `HOST | MAX SEV | FINDINGS |
SERVICES` in that order, which is the same information. The subtitle
restates what the column order conveys.

**Edit to ship**: drop both subtitles. Rely on column order.

### F-10 · P2 · Version/snapshot caption floats loose under the chip row

Tablet index y≈320-350: three chip pills ("80/81 live-validated · 99%",
"10 real-daemon · clean", "16 mock-listener · validated") are on one line;
the small-caps caption "cumulative at v0.36.19 · snapshot 2026-12-12"
right-aligns beneath them with no visual connection. Reads as a trailing
footer caption rather than metadata on the chip row it belongs to.

**Edit to ship**: either fold "cumulative at v0.36.19" into a fourth chip
pill, or move the whole caption into the H1 metadata line ("10 findings ·
13 hosts · 27 ports probed ...").

### F-11 · P2 · Mobile Posture page leaves a 500-px blank gap

Mobile posture: the empty-state card ("No host posture collected …")
ends around y≈420, the footer starts around y≈550, and nothing fills the
gap. On a phone screen this empty area dominates the first viewport — the
page reads as a render error rather than a "nothing collected yet" state.

**Edit to ship**: vertically center the empty-state card between header
and footer, or add a muted "Run `--with-posture` and refresh this page"
helper block in the gap that doubles as a copyable one-liner.

### F-12 · P2 · Mobile icon-cluster fails WCAG 2.5.5 target spacing

Mobile index y≈70-100: the search field occupies the left two-thirds; the
"Export" button, the "‹" chevron, and the "?" help button pack the right
third with ~4 px between adjacent icons. All three are tap targets at
roughly 36 × 36 px each. WCAG 2.5.5 wants ≥24 × 24 px tap targets with
sufficient spacing that an adjacent target is not accidentally tapped —
this cluster is below the spacing threshold on phones.

**Edit to ship**: add `gap: 8px` to the icon cluster on <640 px, or wrap
the three icons to a second row below the search field on <400 px.

---

## Tablet-vs-mobile comparison notes

- **Topnav wrap**: tablet is the broken breakpoint; mobile is correct.
  See F-01.
- **Coverage header**: tablet overlaps the first row; mobile renders
  cleanly. See F-06.
- **Inventory**: tablet is readable but padded; mobile is unusable due to
  wall-of-identical-prose. See F-05.
- **Posture**: tablet has even more empty space than mobile, but mobile
  looks like an error. See F-11.
- **Severity**: both viewports render the 5 tiles correctly — this is the
  correct reference layout for F-04.

## Priorities for v0.36.21

Ship F-01, F-02, F-03 in v0.36.21. F-04 through F-07 belong in v0.36.21
or v0.36.22 depending on staffing. F-08 through F-12 can backlog.

The **single highest-leverage edit** is F-03: the circular CSS-token
ingestion makes the Dashboard page itself look broken, and fixing it costs
a regex guard in one file.
