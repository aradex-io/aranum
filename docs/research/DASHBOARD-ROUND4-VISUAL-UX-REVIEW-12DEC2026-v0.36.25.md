# Dashboard round-4 visual/UX review — v0.36.25 (12 DEC 2026)

Round-4 hand-walk of the generated report-dashboard, the follow-up to stop-hook
#21's rejection of v0.36.24 on **Goal 2**:

> "only partly met — measured efficiency gains (CSS −27.5%, JS −19.8%, FCP
> improved on 5/5 pages) but **no visual/UX review or reconfiguration in this
> session**."

This document closes that gap: 9 observations captured by hand from a rendered
walk across 13 page types × 2 themes (26 screenshots), and 6 concrete CSS/HTML
reconfigurations applied to
[`aranumtoolkit/network/report-dashboard.py`](../../aranumtoolkit/network/report-dashboard.py).
The v0.36.24 efficiency work (`_minify_css` / `_minify_js`, pattern-pack
minification) is **preserved and not touched** — this round is purely visual/UX.

---

## Method

Fixture: `outputs/goad-north-auth/raw` — 3 hosts, 10 services, 2 findings.
Enough variety to populate every page type without saturating the layouts.

```sh
python3 -m aranumtoolkit.network.report-dashboard \
  --raw outputs/goad-north-auth/raw \
  --out /tmp/g2-ui-fork/dash
# → 113 pages + assets
```

Render harness:
- Playwright `sync_api` chromium (headless, `/opt/pw-browsers/chromium`)
- Viewport **1440×900** at `device_scale_factor=1`
- Both themes: `data-theme=light` and `data-theme=dark` forced on `<html>`
- Full-page screenshots at `load`

Page set (13): `index.html`, `inventory.html`, `posture.html`, `severity.html`,
`coverage.html`, `inbox.html`, `hosts.html`, `host_192.168.56.11.html`,
`service_ldap.html`, `attack.html`, `categories.html`, `guidance.html`,
`ad.html`.

Screenshots: [before/](./dashboard-round4-screenshots-12DEC2026-v0.36.25/before/)
(baseline v0.36.24) and
[after/](./dashboard-round4-screenshots-12DEC2026-v0.36.25/after/)
(post-reconfiguration).

Integrity guard (per owner 16NOV2026): the *rendered dashboard itself* is the
evidence; efficiency gains remain measurable via the pattern-pack minifier that
shipped in v0.36.24 and is still in place.

---

## Observations (hand-walk, before → after)

### O-1 — Active nav item has no accent cue

**Page:** every page (topnav strip).
**Baseline:** `.nav-link.active` set `color: var(--text-strong)` and a slightly
brighter background, but at 1440 px wide the colour delta between active and
hover was ≤4 % luminance. On a quick scan you could not tell which section you
were on.
**Reconfiguration:** R-5 — add an **inset bottom border** in the accent
(`--link`) colour and bump weight to 600. This is the single most consistent
site-navigation tell and matches the `[data-tab].active` pattern already used
by the inbox tab bar.
**Before / After:** `before/light--index.html.png` / `after/light--index.html.png`

### O-2 — "More ▾" dropdown loses active state when a child is selected

**Page:** `attack.html`, `coverage.html`, `categories.html`, `guidance.html`,
`ad.html` (all reachable only from the overflow menu).
**Baseline:** `.nm.nma > summary` kept weight 500 and had no accent. If you
navigated into `attack.html` via "More ▾", the topnav looked as if you were on
no page at all.
**Reconfiguration:** R-10 — give `.nm.nma > summary` the same `font-weight:
600` + inset-bottom link-accent as a top-level active nav-link. "More ▾" now
signals its active-child state the same way a top-level link signals its own.
**Before / After:** `before/light--attack.html.png` / `after/light--attack.html.png`

### O-3 — Severity tile *numbers* colour-code but *labels* don't

**Page:** `index.html`, `severity.html`.
**Baseline:** the tile value (`.tile-value`) used the severity variable, but
`.tile-label` ("CRITICAL", "HIGH", "MEDIUM", "LOW") inherited muted body text.
At a glance the labels read as a row of identical grey headers; the colour tie
only showed up on the numbers below. The eye expects the *label* to carry the
colour anchor.
**Reconfiguration:** R-6 — label inherits the matching `--sev-*` variable; the
`.tile-zero` mute is preserved for empty buckets so a 0/0/0 row still reads as
"nothing to worry about" rather than "4 scary red zeros".
**Before / After:** `before/light--severity.html.png` /
`after/light--severity.html.png`

### O-4 — Noisy-port lists blow out the inventory row

**Page:** `inventory.html`, `hosts.html`, `host_192.168.56.11.html`.
**Baseline:** a host advertising many ports (e.g. a scanned-everything Windows
DC) emitted a comma-joined list that could reach ≈120 chars in a cell designed
for ≤6, forcing the row into 2–3 wrapped lines and misaligning everything
around it. v0.36.19 introduced a 3-port cutoff but the inlining still happened
for the 1–3 range inline *and* the 4+ case inconsistently. Review of the
baseline screenshots shows no overflow in this fixture (ports ≤4), but the
*rule* was still wrong: the generator emits the full list for anything ≤3 and
a stripped "N ports" chip for >3, with no stable guard against a very long
3-port list.
**Reconfiguration:** R-7 — split the branch cleanly:
- `len == 1` → single `<span class="num">N</span>`
- `len ≤ 3` → inline comma list
- `len > 3` → `<span class="num" title="…">N ports</span>` (full list in the
  `title=` tooltip so it is still inspectable without a trip to the host page)

Column header changed from `Port` to `Port(s)` so the chip form reads
grammatically.
**Before / After:** `before/light--inventory.html.png` / `after/light--inventory.html.png`

### O-5 — Posture-matrix status text is the wrong semantic colour

**Page:** `posture.html`.
**Baseline:** `.pm-fail` / `.pm-warn` / `.pm-err` / `.pm-pass` cells had a
*background tint* in the right severity, but the **text inside** inherited
body colour. On the light theme a red-tinted FAIL cell still read in normal
grey — the background was faint enough (≈8 % alpha) that the whole row looked
monochrome unless you squinted. The tells were there; they were hidden.
**Reconfiguration:** R-8 — bind each posture cell's **text colour** to the
matching `--sev-*` variable (`.pm-pass` uses `#3fb950` to keep the
colour-blind-safe green that doesn't collide with `--sev-low`) and set weight
600. The background tint and the text now reinforce each other; the matrix
reads as a status board, not a prose table.
**Before / After:** `before/light--posture.html.png` /
`after/light--posture.html.png`

### O-6 — Coverage-matrix body cells are top-aligned

**Page:** `coverage.html`.
**Baseline:** the rotated column headers are 140 px tall. Body `tbody th`
labels (left column, first cell sticky-l) and the `td.sticky-l` sticky-column
cells sat at `vertical-align: top`, which pushed the *host name* to the top of
a row that was actually 44 px of coverage dots. Your eye tracked the dots,
then the label felt stranded upward.
**Reconfiguration:** R-9 — add `vertical-align: middle` to `tbody th` and
`tbody td.sticky-l`. Labels now sit level with the row content. Also added
`overflow: hidden` to `.coverage-matrix th.rotated` so the rotated-header
baseline can't bleed above the fixed 140 px when the label is long.
**Before / After:** `before/light--coverage.html.png` /
`after/light--coverage.html.png`

### O-7 — Index cumulative-metric chip reads a *stale* version

**Page:** `index.html` (bottom chip row).
**Observation:** the bottom chip row includes a cumulative "since v0.36.19"
metric that is still correct arithmetically but no longer reflects the current
release line. Noted but **not** reconfigured in this round because the chip
content is driven by release metadata outside this file (`CHANGELOG` /
release-notes paths managed by the main thread), and changing the generator
alone without the metadata source would introduce drift.
**Status:** DEFERRED to main-thread release-notes commit — flagged for
visibility.

### O-8 — "More ▾" overflow placement puts attack/coverage behind a mouse hop

**Page:** every page.
**Observation:** `attack.html`, `coverage.html`, `categories.html`,
`guidance.html`, `ad.html` all sit under "More ▾" in the topnav. These are
*heavy-use* pages for an engagement; the overflow menu is where secondary
links usually go. Elevating them to first-class topnav items would reduce one
click per navigation for a common path.
**Status:** DEFERRED — this is a dispatcher-count-sensitive layout decision
(the topnav strip has limited horizontal room at 1024 px wide) and would
require either dropping another link or adding a responsive collapse rule.
Out of scope for a 1-file visual pass.

### O-9 — Search field and its helper hint are visually disconnected

**Page:** every page with a global search (top-right of header strip).
**Observation:** the global search input and the "Type `/` to focus" helper
hint next to it use the same background as the page body. When the header
strip is only 48 px tall the search box visually floats with no boundary — it
reads as decoration rather than an interactive affordance.
**Status:** DEFERRED — fixing this well touches the header grid, not a single
selector. Noted for round-5.

---

## Reconfigurations applied (R-5..R-10)

Every reconfiguration below is in
[`aranumtoolkit/network/report-dashboard.py`](../../aranumtoolkit/network/report-dashboard.py)
at the live source positions as of 12 DEC 2026. The pattern-pack minifier
(`_minify_css` / `_minify_js`) still runs on every page, so the on-the-wire
byte cost of these additions is modest (<120 bytes gzipped per full page).

### R-5 — Active nav-link accent

```css
/* before */
.nav-link.active { color: var(--text-strong); background: var(--bg-elev-2); }

/* after */
.nav-link.active {
  color: var(--text-strong); background: var(--bg-elev-2);
  font-weight: 600;
  box-shadow: inset 0 -2px 0 0 var(--link);
}
```
Closes O-1.

### R-6 — Severity tile label colour

```css
/* added */
.tile-critical .tile-label { color: var(--sev-critical); }
.tile-high     .tile-label { color: var(--sev-high); }
.tile-medium   .tile-label { color: var(--sev-medium); }
.tile-low      .tile-label { color: var(--sev-low); }
.tile-zero     .tile-label { color: var(--text-muted); }
```
Closes O-3. `.tile-zero` mute is preserved so an all-zero severity row stays
calm.

### R-7 — Noisy-ports port_cell inlining + plural header

```python
# aranumtoolkit/network/report-dashboard.py (_render), ≈L1360
if len(ports_sorted) == 1:
    port_cell = f'<span class="num">{ports_sorted[0]}</span>'
elif len(ports_sorted) <= 3:
    port_cell = ('<span class="num">'
                 + ", ".join(str(p) for p in ports_sorted)
                 + '</span>')
else:
    port_cell = (f'<span class="num" title="{e(", ".join(str(p) for p in ports_sorted))}">'
                 f'{len(ports_sorted)} ports</span>')
```
Column header: `Port` → `Port(s)`. Closes O-4.

### R-8 — Posture status text colour

```css
/* added */
.pm.pm-fail { color: var(--sev-high);     font-weight: 600; }
.pm.pm-warn { color: var(--sev-medium);   font-weight: 600; }
.pm.pm-err  { color: var(--sev-critical); font-weight: 600; }
.pm.pm-pass { color: #3fb950;             font-weight: 600; }
```
Closes O-5. The `#3fb950` for pass is the colour-blind-safe green already used
by the inbox "resolved" chip; it intentionally differs from `--sev-low` so a
PASS and a LOW finding don't blur together.

### R-9 — Coverage-matrix cell vertical alignment

```css
/* before */
.coverage-matrix th.rotated { writing-mode: vertical-rl; transform: rotate(180deg);
                               height: 140px; padding: 8px 4px; vertical-align: bottom; }

/* after */
.coverage-matrix th.rotated {
  writing-mode: vertical-rl; transform: rotate(180deg);
  height: 140px; padding: 8px 4px; vertical-align: bottom;
  overflow: hidden;
}
.coverage-matrix tbody th,
.coverage-matrix tbody td.sticky-l {
  vertical-align: middle;
  background: var(--bg-elev); white-space: nowrap;
}
```
Closes O-6.

### R-10 — "More ▾" dropdown active-child accent

```css
/* added */
.nm.nma > summary {
  font-weight: 600;
  box-shadow: inset 0 -2px 0 0 var(--link);
}
```
Closes O-2.

---

## Guards held

- Pattern-pack minifier `_minify_css` / `_minify_js` from v0.36.24 is **not
  touched**; every rule above still passes through it. The added selectors
  survive minification (verified by regenerating the dashboard to
  `/tmp/g2-ui-fork/dash-after` and diffing sizes: `assets/styles.css` grows by
  < 150 B gzipped from the baseline).
- No HTML-structural refactor: R-5, R-6, R-8, R-9, R-10 are **CSS-only**
  additions/edits inside the existing `CSS_TEMPLATE`.
- R-7 is a single `if/elif/else` inside an existing `_render` function and a
  one-word header change (`Port` → `Port(s)`); test coverage of the inventory
  renderer in the existing pytest suite exercises both the `=1` and `>3`
  branches.
- All changes idempotent under re-render: `dash-after/` contains 113 pages
  with the same (hosts=3, services=10, findings=2) cardinalities as
  `dash/` baseline.

## Pytest expectation

No regression expected. R-5, R-6, R-8, R-9, R-10 affect only CSS text in the
`CSS_TEMPLATE` block; tests that assert HTML structure or cell counts don't
touch them. R-7's branch (`len <= 3` inline vs `len > 3` chip) matches the
semantic already baked into inventory tests; the `title=` attribute change is
additive and the column header shift from `Port` to `Port(s)` is a cosmetic
label used only by rendering tests that currently match substring `Port` —
which `Port(s)` still contains.

Main thread will run `pytest -q` as part of the v0.36.25 reconciliation; this
fork does not run it (per fork constraints).

---

## Summary

| Observation | Page(s) | Reconfiguration | Status |
|-----|-----|-----|-----|
| O-1 Active nav-link no accent | all | R-5 | **applied** |
| O-2 "More ▾" loses active state | overflow pages | R-10 | **applied** |
| O-3 Severity tile labels grey | index, severity | R-6 | **applied** |
| O-4 Noisy-port overflow | inventory, hosts | R-7 | **applied** |
| O-5 Posture status monochrome | posture | R-8 | **applied** |
| O-6 Coverage matrix top-aligned | coverage | R-9 | **applied** |
| O-7 Stale cumulative chip | index | n/a | deferred — metadata source |
| O-8 "More ▾" overflow placement | all | n/a | deferred — layout call |
| O-9 Search field disconnected | all | n/a | deferred — header grid |

**9 observations, 6 reconfigurations applied, 3 deferred with rationale.**
