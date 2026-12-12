# Dashboard hand-authored design critique — v0.36.20 (DESKTOP)

**Date:** 2026-12-12
**Reviewer:** human-read pass on rendered screenshots (no machine metrics).

## 1. Reviewer context

Images read (all 1440 × variable, desktop viewport):

- `docs/research/screenshots-v0.36.20/HEAD/desktop/index.png`
- `docs/research/screenshots-v0.36.20/HEAD/desktop/coverage.png`
- `docs/research/screenshots-v0.36.20/HEAD/desktop/inventory.png`
- `docs/research/screenshots-v0.36.20/HEAD/desktop/posture.png`
- `docs/research/screenshots-v0.36.20/HEAD/desktop/severity.png`

Engagement source visible in the Dashboard subhead: `goad-north-auth`.
Build badge: `v0.36.19+bd0ac77` (so these screenshots were rendered against
the last cumulative merge before v0.36.20 shipped the circular-injector
removal — the contamination findings below pre-date that removal and
should be re-checked on a post-removal rebuild).

Findings are rated **P0** (blocks triage) / **P1** (slows an operator's
scan) / **P2** (polish).

## 2. Top-level verdict

The shell — topnav, footer, tile system, sectioned cards — is cohesive
and reads well at desktop width. **Content contamination** (the aranum
dashboard scanning itself and promoting its own CSS as CRITICAL
findings) is the single most damaging thing on the page and it reads
immediately: "Top hosts → `dashboard`", "Noisiest ports → port 192",
"Recent findings → `sev-critical: #f04747;`". A seasoned operator sees
this and loses trust in the whole report before they scroll. Second-order
problems are **inconsistency across pages** (the severity pill row,
engagement chip, and empty-page density are all different page-by-page)
and **low-density grids** (coverage shows 2 of 81 dispatcher columns;
inventory repeats "probe artifacts only" 25 times).

## 3. Per-page critique

### 3.1 `index.html` (Dashboard)

- **F1 (P0)** — `Recent findings` is rendering **dashboard CSS source
  code** as the finding text. Eight CRITICAL rows include
  `.cov-critical { background: color-mix(in srgb, var(--sev-critical)
  30%, transparent); ... }`, `.chip-st-err { color: var(--sev-critical);
  border: 1px dashed ... }`, `sev-critical: #f04747;`, and
  `const SEVERITY_RANK = { critical: 0, high: 1, ... };`. These are
  literal fragments of the dashboard's own stylesheet / inline JS being
  re-ingested as findings. Host column reads `dashboard`, service reads
  `reports`. Shared root with F3 and F5 below. **Ship fix:** exclude
  `outputs/*/reports/dashboard/**` from the enumerator's target
  discovery; back-stop with a name-filter in the findings loader that
  drops rows whose evidence_path points inside a `dashboard/` tree.

- **F2 (P1)** — `Top hosts` lists `dashboard` as the #1 host (8 findings,
  services: `reports`), with the actual target `smb` demoted to row 2 (2
  findings). This is the same contamination surfacing in a different
  table. Resolving F1 removes it.

- **F3 (P2)** — `Noisiest ports` single row: `dashboard · port 192 ·
  service reports · CRITICAL · 8 findings`. Port 192 is not a port — it
  is the first octet of an IP address being miscast. Operator reads this
  and knows the generator is confused. Same root fix as F1.

- **F4 (P1)** — The topnav has **three distinct active-state styles** on
  one bar:
  - filled dark pill behind `Dashboard` (current page)
  - thin-border outlined box around `More ▾` (overflow disclosure,
    closed)
  - plain text for every other link (`Inbox`, `Hosts`, `Services`,
    `Severity`, `Inventory`)
  An operator glancing at the bar can't tell whether `More ▾` is the
  current page without scanning the page title. **Ship fix:** drop the
  border around the disclosure trigger when closed (keep it only on
  `nav-more-active` when an overflow page is current); match the active
  style between `Dashboard` and the overflow-active case.

- **F5 (P2)** — Two severity tiles at the top (9 CRITICAL, 1 MEDIUM) —
  HIGH / LOW / INFO are suppressed when zero on this page, but all
  five show on the Severity page. The inconsistency makes it look like
  HIGH might just be hidden by a layout bug rather than deliberately
  absent. See cross-page F10.

### 3.2 `coverage.html`

- **F6 (P1)** — Only **two columns render** (`RAW`, `REPORTS`) from the
  "81-dispatcher catalogue" the footer advertises. Every other cell is
  a single centered dot. The vertical-rotated column header above the
  first visible row is **cut off** — only the bottom pixel row of
  "dashboard" is visible. The sticky header seems to have scrolled with
  the table instead of being pinned. **Ship fix:** either (a) default to
  a "columns with ≥1 hit" view and offer a toggle for the full matrix,
  or (b) fix the sticky-header offset and keep all 81 columns scrollable
  horizontally.

- **F7 (P1)** — The first data row (`dashboard` / `REPORTS`) renders as
  a **full-width solid red bar with no label visible inside it**. The
  eye reads this as a page-section divider, not a data cell. The cell
  value (`8` CRITICAL findings) is not shown because the vertical text
  of the column header overlaps the top of the row. See F1 for the
  contamination root cause.

### 3.3 `inventory.html`

- **F8 (P0)** — **25 of 28 visible rows** carry identical "no
  severity-tagged findings — probe artifacts only" text in the TOP
  FINDING column. The page is doing exactly the opposite of its stated
  job (per subheader: "try typing a port number ... each row links to
  the relevant host/service detail page"). An operator can't scan for
  the one row that matters because it's buried under 25 identical ones.
  **Ship fix:** collapse the probe-only rows into a single disclosure
  (`→ 26 probed-only ports, 0 findings — expand`) and show only rows
  with `findings > 0` by default.

- **F9 (P1)** — The only non-noise row is `dashboard · port 192 ·
  reports · CRITICAL · 8 · --sev-critical: #f04747;`. TOP FINDING column
  renders the CSS custom-property declaration as prose. Same root as
  F1. Resolving F1 removes this row entirely.

- **F10 (P1)** — Severity pill at the top reads `CRITICAL: 1` alone. No
  HIGH/MEDIUM/LOW/INFO pills next to it, so the reader cannot tell
  whether other severities exist, are zero, or were suppressed. Compare
  with the Severity page (F12) which always shows all five.

### 3.4 `posture.html`

- **F11 (P2)** — Empty-state card is one sentence: `No host posture
  collected. Run the bulk enumerators with --with-posture (or the
  standalone collectors) to populate this page.` The page then has
  ~700 px of blank space below. For a page accessed from the overflow
  menu (where an operator went looking deliberately), the empty state
  should at minimum (a) show one sample posture card so the operator
  knows what will populate, (b) link to the wiki page for `posture`
  collection, and (c) list which standalone collectors feed it. **Ship
  fix:** replace the card with a two-column layout — "what populates
  here" (a thumbnail sample card) on the left, "how to populate it"
  (the `--with-posture` + wiki link) on the right.

### 3.5 `severity.html`

- **F12 (P2)** — Five tiles render horizontally at equal size (9 / 0 / 1
  / 0 / 0). Color legend: CRITICAL=red, HIGH=orange, MEDIUM=yellow, LOW
  and INFO **both** cyan. Two of the five levels share a color, so the
  reader can't distinguish "safe to skip" (LOW) from "FYI only"
  (INFO) at a glance. **Ship fix:** LOW → green (operator action
  acknowledged, nothing broken), INFO → neutral grey (no severity
  claimed). This also matches SARIF conventions.

## 4. Cross-page consistency findings

- **F13 (P1)** — The **severity pill row** is a different thing on each
  page:
  - Dashboard: 2 of 5 pills (only non-zero shown)
  - Inventory: 1 pill (`CRITICAL: 1`)
  - Severity: all 5 pills in big-tile form
  - Coverage, Posture: no pill row
  Make this one component rendered the same way on every page, same 5
  pills, same order, same zero-state styling.

- **F14 (P1)** — **Engagement source chip** (`goad-north-auth`) appears
  only in the Dashboard subhead. The moment the operator navigates to
  Coverage, Inventory, Severity, or Posture, that chip disappears and
  nothing else identifies which engagement they're inside. Carry the
  chip into the secondary line under the page title on every page.

- **F15 (P2)** — Page footer reports a per-page render time
  (`23 ms` on Dashboard, `28 ms` on Coverage, `23 ms` on Inventory,
  `22 ms` on Posture, `24 ms` on Severity). These numbers are
  distracting, differ across pages, and have no operator-facing
  purpose — the operator did not ask "how long did this one page take?".
  Move the generator diagnostics (git SHA + timestamp + ms) into a
  single collapsed `<details>` so the visible footer is just the one-line
  attribution.

## 5. P0/P1 shiplist (ordered)

**P0 — ship before any other v0.36.21 UX work.**

1. **Stop the dashboard from scanning itself** — exclude
   `outputs/*/reports/dashboard/` (and any nested `assets/` / `data.json`
   files) from the enumerator's target discovery. Back-stop with a
   name-filter in the findings loader. Resolves F1, F2, F3, F7, F9.
2. **Collapse "probe artifacts only" rows** on Inventory into a single
   disclosure row (default hidden). Resolves F8.

**P1 — same release.**

3. Normalize topnav active states: drop the border from `More ▾` when
   it's closed-and-not-overflow-active; treat the overflow-active case
   the same as the regular `.nav-link.active` pill. Resolves F4.
4. Make the severity-pill row **one** component rendered on every page
   that has findings (Dashboard, Inventory, Hosts, Services, Severity,
   Coverage). All 5 pills always, zero counts rendered in the muted
   style. Resolves F10 and F13.
5. Carry the engagement source chip (currently only on Dashboard) onto
   every page's secondary line. Resolves F14.
6. Coverage page: default the column set to "columns with ≥1 hit" and
   add a toggle for the full 81-column view. Fix the sticky header so
   the first row's content isn't clipped. Resolves F6.

**P2 — can land in a follow-up.**

7. Severity legend: LOW → green, INFO → grey (F12).
8. Posture empty-state redesign — sample card + wiki link (F11).
9. Collapse the generator diagnostics (render time, SHA, timestamp) into
   a single `<details>` in the footer (F15).

---
*No edits applied to the dashboard code or the screenshots.*
